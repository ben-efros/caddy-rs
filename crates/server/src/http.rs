//! Conversion between hyper messages and the transport-agnostic HTTP engine types.
//!
//! This module also enforces the per-server request-body limit (caddy-rs hardening extension,
//! see [`crate::limits`]) and converts body-read failures into HTTP status codes.
//!
//! ## Request-body streaming
//!
//! Request bodies are passed to the engine as `caddy_rs_http::RequestBody`, which can be buffered
//! bytes or a stream. The server streams `hyper::body::Incoming` without collecting it when:
//!
//! * the router contains no handler that needs a buffered body (`reverse_proxy` today; request
//!   streaming through the proxy is the T-PROXY-004 follow-up), and
//! * a valid `Content-Length` was declared (the load-time limit check is enough) or no
//!   `max_request_body_size` is configured.
//!
//! A chunked body with a configured limit keeps the bounded buffered path so the limit can be
//! enforced before dispatch (`413`), preserving T-HTTP-013 semantics. On the streaming path the
//! limit is enforced lazily by `RequestBody::with_limit` as the body is read, and handlers that
//! never read the body leave it unread (Caddy's lazy limit semantics).
//!
//! Response bodies are handed to hyper as [`caddy_rs_http::Body`], which can be either a buffered
//! `Bytes` value or a streamed body. The router's streaming entry point
//! ([`Router::handle_streaming`]) is used so handlers that can stream (the reverse proxy today)
//! are never buffered at the connection boundary. The legacy buffered [`Response`] is converted on
//! the spot, so every handler keeps working unchanged.
//!
//! ## Framing policy
//!
//! Hyper frames a body without `Content-Length` as chunked (HTTP/1.1) or with DATA frames
//! (HTTP/2). A stale `Content-Length` is worse than a missing one: it can truncate or hang a
//! response. The server therefore keeps an upstream `Content-Length` header only when it matches
//! [`Body::exact_size`]; otherwise it removes the header and lets hyper frame the body. A
//! mid-stream body error is propagated to hyper after the headers have been sent, which aborts the
//! downstream connection instead of attempting a 5xx that can no longer be written.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use bytes::Bytes;
use http::{Method, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;

use caddy_rs_admin::access_log::AccessLogContext;
use caddy_rs_http::{
    Body, ClientCertificate as HttpClientCertificate, Request, RequestBody, Response,
    ResponseOutcome, Router, StreamingBody, StreamingResponse, Tunnel,
};
use caddy_rs_proxy::trusted_proxies::ServerTrustedProxies;

use crate::auto_https::AutomaticHttpsServing;
use crate::limits::{BufferedBodyReservation, ServerLimits};

/// One served request at the hyper connection boundary.
///
/// Most requests produce a normal (possibly streaming) response. A protocol switch additionally
/// hands the server the upgraded upstream tunnel plus the pending client-side upgrade future; the
/// connection layer spawns the bidirectional copy and writes the 101 response.
pub(crate) enum ServedResponse {
    /// A normal (possibly streaming) response.
    Response(hyper::Response<Body>),
    /// A protocol switch: write `response`, then tunnel the client and `tunnel` together.
    Upgraded {
        /// The response to write to the client: `101 Switching Protocols` for an HTTP/1.1
        /// upgrade, or `200 OK` for an HTTP/2 extended CONNECT.
        response: hyper::Response<Body>,
        /// The upgraded upstream connection.
        tunnel: Tunnel,
        /// The pending client-side upgrade.
        on_upgrade: OnUpgrade,
        /// Whether this is an HTTP/2 extended CONNECT (RFC 8441) tunnel rather than an HTTP/1.1
        /// `101` upgrade.
        extended_connect: bool,
    },
}

/// Serve one hyper request through a router with the server's default limits.
pub async fn serve_request(
    router: Arc<Router>,
    request: hyper::Request<Incoming>,
    remote_addr: Option<SocketAddr>,
    tls: bool,
) -> hyper::Response<Body> {
    serve_request_with_limits(&ServerLimits::default(), router, request, remote_addr, tls).await
}

/// Serve one hyper request through a router, enforcing the server's request limits.
///
/// An oversized request body produces `413 Request Entity Too Large`; nothing is forwarded to
/// the handler. The limit is configured by the caddy-rs server-level extension
/// `max_request_body_size` (see [`ServerLimits`]) and is enforced for both `Content-Length` and
/// chunked request bodies.
///
/// The response body is returned unbuffered (see the module docs); the body type is
/// [`caddy_rs_http::Body`], which hyper streams.
pub async fn serve_request_with_limits(
    limits: &ServerLimits,
    router: Arc<Router>,
    request: hyper::Request<Incoming>,
    remote_addr: Option<SocketAddr>,
    tls: bool,
) -> hyper::Response<Body> {
    serve_request_with_limits_and_alpn(limits, router, request, remote_addr, tls, None).await
}

/// Like [`serve_request_with_limits`], also recording the negotiated TLS ALPN protocol in the
/// request context.
///
/// The internal HTTP [`Request`] carries `tls` and per-request variables; the negotiated ALPN
/// protocol is exposed to handlers as the `tls.alpn` variable (for example
/// `{http.vars.tls.alpn}`), which is how this build forwards HTTP/2-vs-HTTP/1.1 information into
/// the router. The Caddy `{http.request.tls.*}` placeholder family remains a documented gap
/// (T-ROUTE-030).
pub async fn serve_request_with_limits_and_alpn(
    limits: &ServerLimits,
    router: Arc<Router>,
    request: hyper::Request<Incoming>,
    remote_addr: Option<SocketAddr>,
    tls: bool,
    tls_alpn: Option<&str>,
) -> hyper::Response<Body> {
    serve_request_with_automatic(
        limits,
        router,
        request,
        remote_addr,
        tls,
        tls_alpn,
        None,
        None,
    )
    .await
}

/// Like [`serve_request_with_limits_and_alpn`], with automatic-HTTPS pre-routing: ACME HTTP-01
/// challenge responses and HTTP→HTTPS redirects are handled before the router runs.
///
/// Pre-routing responses stay fully buffered (they are small static bodies). This entry point does
/// not carry a client upgrade future; an upstream protocol switch is reported as `502` because a
/// tunnel cannot be established without the connection layer. The server listener uses
/// [`serve_request_with_automatic_upgradable`] instead.
pub(crate) async fn serve_request_with_automatic(
    limits: &ServerLimits,
    router: Arc<Router>,
    request: hyper::Request<Incoming>,
    remote_addr: Option<SocketAddr>,
    tls: bool,
    tls_alpn: Option<&str>,
    automatic: Option<Arc<AutomaticHttpsServing>>,
    sni: Option<String>,
) -> hyper::Response<Body> {
    match serve_request_with_automatic_upgradable(
        limits,
        router,
        request,
        remote_addr,
        None,
        tls,
        tls_alpn,
        automatic,
        None,
        Arc::new(ServerTrustedProxies::default()),
        None,
        None,
        sni,
        &[],
        None,
    )
    .await
    {
        ServedResponse::Response(response) => response,
        ServedResponse::Upgraded { .. } => {
            // `on_upgrade` is None here, so the upgradable function never returns this variant.
            response_with_identity(
                limits,
                status_response(
                    StatusCode::BAD_GATEWAY,
                    "502 Bad Gateway: protocol upgrade requires the connection layer",
                ),
            )
        }
    }
}

/// The request body of one HTTP/3 request, as handed to the router.
#[cfg(feature = "http3")]
pub(crate) enum H3RequestBody {
    /// The whole body, already collected (bounded and reserved against the buffered-body budget by
    /// the caller). Used when a handler in the route tree needs the complete body up front.
    Buffered(Bytes),
    /// A body fed chunk by chunk from the QUIC stream while the handler consumes it, so a file of
    /// any size flows through without being held in memory. The status is set by the body reader
    /// when the upload fails (timeout, length mismatch, transport error); see [`serve_internal_h3`].
    Streaming(StreamingBody, Arc<std::sync::atomic::AtomicU16>),
}

/// Serve one HTTP/3 request through the router.
///
/// HTTP/3 requests arrive through `h3` as `http::Request<()>` plus a stream. The body is either
/// already collected (bounded by the buffered-body limit and budget) or a stream the handlers pull
/// from, bounded lazily by `max_request_body_size` exactly like HTTP/1.1 and HTTP/2. This then runs
/// the exact same internal [`caddy_rs_http::Request`] pipeline as
/// HTTP/1.1/HTTP/2: server-level trusted-proxy resolution, `tls.alpn`, local-address variables and
/// [`caddy_rs_http::Router::handle_upgradable`]. Protocol upgrades (WebSocket/WebTransport) are not
/// supported over HTTP/3 and are reported as `501 Not Implemented` instead of a silent downgrade.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "http3")]
pub(crate) async fn serve_internal_h3(
    limits: &ServerLimits,
    router: Arc<Router>,
    parts: http::request::Parts,
    body: H3RequestBody,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    tls: bool,
    tls_alpn: Option<&str>,
    trusted_proxies: Arc<ServerTrustedProxies>,
    client_certificate: Option<HttpClientCertificate>,
    tls_connection: Option<caddy_rs_http::TlsConnection>,
    sni: Option<String>,
    access_log: Option<Arc<AccessLogContext>>,
) -> ServedResponse {
    let mut parts = parts;
    // HTTP/3 alias filtering happens before body-limit decisions and routing.
    limits.filter_headers(&mut parts.headers);
    let limit = limits.max_request_body_size;
    let path = parts.uri.path().to_string();
    let declared_length = declared_content_length(&parts.headers);
    if let (Some(limit), Some(declared)) = (limit, declared_length) {
        if declared > limit {
            tracing::debug!(
                limit,
                declared,
                path = %path,
                "request body exceeds max_request_body_size"
            );
            return served_response_with_identity(
                limits,
                status_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "413 Request Entity Too Large",
                ),
            );
        }
    }
    if let (Some(limit), H3RequestBody::Buffered(body)) = (limit, &body) {
        if body.len() as u64 > limit {
            return served_response_with_identity(
                limits,
                status_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "413 Request Entity Too Large",
                ),
            );
        }
    }
    let mut internal = Request::new(parts.method, parts.uri);
    internal.version = parts.version;
    internal.headers = parts.headers;
    internal.remote_addr = remote_addr;
    internal.tls = tls;
    internal.tls_connection = tls_connection;
    internal.client_certificate = client_certificate;
    internal.sni = sni;
    if let Some(access_log) = &access_log {
        internal = internal.with_access_log(Arc::clone(access_log));
    }
    let mut body_failure = None;
    match body {
        H3RequestBody::Buffered(body) => internal.body = body,
        H3RequestBody::Streaming(mut stream, failure) => {
            body_failure = Some(failure);
            // The limit is applied lazily by `RequestBody::with_limit`; the shared counter records
            // the bytes the handlers actually read (Caddy's `bytes_read`).
            if let Some(access_log) = &access_log {
                stream = stream.with_counter(access_log.request_bytes());
            }
            let mut body = RequestBody::streaming(stream).with_limit(limit);
            // SEC-MIN-RATE: enforce read_min_rate over the read_idle_timeout window (R2-R7, R10).
            if let (Some(rate), Some(window)) =
                (limits.read_min_rate, limits.read_min_rate_window())
            {
                body = body.with_min_rate(rate, window, Instant::now());
            }
            internal = internal.with_streaming_body(body);
        }
    }
    if let Some(local) = local_addr {
        internal
            .vars
            .insert("http.request.local".to_string(), local.to_string());
        internal.vars.insert(
            "http.request.local.host".to_string(),
            local.ip().to_string(),
        );
        internal.vars.insert(
            "http.request.local.port".to_string(),
            local.port().to_string(),
        );
    }
    if let Some(alpn) = tls_alpn {
        internal
            .vars
            .insert("tls.alpn".to_string(), alpn.to_string());
    }
    trusted_proxies.apply(&mut internal);
    let is_head = internal.method == http::Method::HEAD;
    let outcome = router.handle_upgradable(internal).await;
    // The request body failed mid-stream (the client stalled, sent a body that disagrees with its
    // `Content-Length`, or the stream broke). A proxy upstream may have seen the failed body as a
    // complete, shorter one and answered success; the client must never be told its upload
    // succeeded, so the handler's answer is replaced.
    if let Some(status) = body_failure
        .as_ref()
        .map(|failure| failure.load(std::sync::atomic::Ordering::SeqCst))
        .filter(|status| *status != 0)
        .and_then(|status| StatusCode::from_u16(status).ok())
    {
        let text = if status == StatusCode::REQUEST_TIMEOUT {
            "408 Request Timeout"
        } else {
            "400 Bad Request"
        };
        return served_response_with_identity(limits, status_response(status, text));
    }
    match outcome {
        Ok(ResponseOutcome::Response(response)) => {
            // SEC-MIN-RATE: enforce write_min_rate over the write_idle_timeout window (R2-R7, R10).
            let write_min_rate = limits
                .write_min_rate
                .zip(limits.write_min_rate_window())
                .map(|(rate, window)| (rate, window, Instant::now()));
            ServedResponse::Response(to_hyper_streaming_with_identity(
                response,
                is_head,
                &limits.server_identity,
                write_min_rate,
            ))
        }
        Ok(ResponseOutcome::Upgrade(_)) => served_response_with_identity(
            limits,
            status_response(
                StatusCode::NOT_IMPLEMENTED,
                crate::listeners::H3_UPGRADE_UNSUPPORTED_BODY,
            ),
        ),
        Err(error) => match error.handler_status() {
            Some(status) => served_response_with_identity(
                limits,
                status_response(status, status.canonical_reason().unwrap_or("error")),
            ),
            None => {
                eprintln!("caddy-rs: handler error: {error}");
                served_response_with_identity(
                    limits,
                    status_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "500 Internal Server Error",
                    ),
                )
            }
        },
    }
}

/// Serve one request, preserving protocol upgrades when `on_upgrade` is supplied.
///
/// `on_upgrade` must have been obtained from the request (via `hyper::upgrade::on(&mut request)`)
/// before the request is consumed. When the router returns an
/// [`ResponseOutcome::Upgrade`](caddy_rs_http::ResponseOutcome::Upgrade) and `on_upgrade` is
/// available, the caller receives [`ServedResponse::Upgraded`] and must write the response and run
/// the tunnel copy. The server-level trusted-proxy policy (`apps.http.servers.<name>
/// .trusted_proxies` + `client_ip_headers`) is applied to the internal request before routing, so
/// the `trusted_proxy`/`client_ip` request variables are available to reverse_proxy, forward_auth
/// and matchers exactly like Caddy's `PrepareRequest`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_request_with_automatic_upgradable(
    limits: &ServerLimits,
    router: Arc<Router>,
    mut request: hyper::Request<Incoming>,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    tls: bool,
    tls_alpn: Option<&str>,
    automatic: Option<Arc<AutomaticHttpsServing>>,
    on_upgrade: Option<OnUpgrade>,
    trusted_proxies: Arc<ServerTrustedProxies>,
    client_certificate: Option<HttpClientCertificate>,
    tls_connection: Option<caddy_rs_http::TlsConnection>,
    sni: Option<String>,
    proxy_vars: &[(String, String)],
    access_log: Option<Arc<AccessLogContext>>,
) -> ServedResponse {
    // Header-alias sanitisation is the first request-header operation: it protects
    // automatic-HTTPS responses, routing, matchers/placeholders, body-limit 413s and
    // error routes alike for HTTP/1.1 and HTTP/2.
    limits.filter_headers(request.headers_mut());
    if !tls {
        if let Some(automatic) = &automatic {
            if let Some(response) = automatic.pre_router_response(&request, local_addr) {
                // The derived automatic-HTTPS listener answers HTTP-01 challenges and the
                // HTTP→HTTPS redirect before routing, so those responses need the same
                // pre-routing identity stamp as the other synthetic responses (DIV-0126).
                return served_response_with_identity(limits, response);
            }
        }
    }
    // HTTP/2 extended CONNECT (RFC 8441): a CONNECT request with `:protocol: websocket` is routed
    // to the normal reverse_proxy upgrade path exactly like an HTTP/1.1 `Upgrade: websocket`
    // request (Caddy's reverse_proxy rewrites it the same way), and the h2 stream is tunnelled to
    // the HTTP/1.1-upgraded upstream. Non-WebSocket/plain CONNECT remains loudly unsupported.
    let mut extended_connect = false;
    if request.version() == Version::HTTP_2 && request.method() == Method::CONNECT {
        match request.extensions().get::<hyper::ext::Protocol>() {
            Some(protocol) if protocol.as_str() == "websocket" => {
                if !http2_extended_connect_enabled() {
                    // Caddy v2.11.7 parity: Go's net/http HTTP/2 server disables extended CONNECT
                    // by default (Go issue #71128) and only enables it when the process runs with
                    // `GODEBUG=http2xconnect=1`. caddy-rs mirrors that gate so a default server
                    // does not advertise or accept RFC 8441 (see the SETTINGS tests).
                    tracing::debug!(
                        "rejecting HTTP/2 extended CONNECT: GODEBUG=http2xconnect=1 is not set"
                    );
                    return served_response_with_identity(limits, status_response(
                        StatusCode::NOT_IMPLEMENTED,
                        "501 Not Implemented: HTTP/2 extended CONNECT is disabled by default                          (Caddy/Go parity; set GODEBUG=http2xconnect=1 to enable it)",
                    ));
                }
                extended_connect = true;
            }
            Some(protocol) => {
                let protocol = protocol.as_str();
                tracing::debug!(
                    protocol,
                    "rejecting unsupported HTTP/2 extended CONNECT protocol"
                );
                return served_response_with_identity(
                    limits,
                    status_response_owned(
                        StatusCode::NOT_IMPLEMENTED,
                        format!(
                            "501 Not Implemented: unsupported HTTP/2 extended CONNECT `:protocol` \
                         `{protocol}` (only `websocket` is supported)"
                        ),
                    ),
                );
            }
            None => {
                tracing::debug!("rejecting HTTP/2 CONNECT without `:protocol`");
                return served_response_with_identity(
                    limits,
                    status_response(
                        StatusCode::NOT_IMPLEMENTED,
                        "501 Not Implemented: HTTP/2 CONNECT without the RFC 8441 `:protocol` \
                     pseudo-header",
                    ),
                );
            }
        }
    }
    let (mut parts, body) = request.into_parts();
    if extended_connect {
        // Caddy's prepareRequest equivalent: give the HTTP/1.1 upstream client a WebSocket upgrade
        // request. The h2 request body is empty (bytes arrive on the upgraded stream after the 2xx
        // response), so only the method and handshake headers change.
        parts.method = Method::GET;
        parts.headers.remove(":protocol");
        parts.headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("Upgrade"),
        );
        parts.headers.insert(
            http::header::UPGRADE,
            http::HeaderValue::from_static("websocket"),
        );
        // Caddy generates a fresh 16-byte `Sec-WebSocket-Key` for the HTTP/1.1 handshake.
        parts.headers.insert(
            "sec-websocket-key",
            http::HeaderValue::from_str(&websocket_key())
                .unwrap_or_else(|_| http::HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ==")),
        );
        if let Some(authority) = parts.uri.authority() {
            parts.headers.entry(http::header::HOST).or_insert_with(|| {
                http::HeaderValue::from_str(authority.as_str())
                    .unwrap_or_else(|_| http::HeaderValue::from_static("localhost"))
            });
        }
    }
    let path = parts.uri.path().to_string();
    let limit = limits.max_request_body_size;
    // A declared body over the limit is rejected before any body bytes are read, for both the
    // buffered and streaming paths. Chunked/unknown-length streams are limited lazily as they are
    // consumed (see `RequestBody::with_limit`); handlers that never read the body leave it
    // unread, which matches Caddy's lazy request-body limit semantics.
    let declared_length = declared_content_length(&parts.headers);
    if let (Some(limit), Some(declared)) = (limit, declared_length) {
        if declared > limit {
            tracing::debug!(
                limit,
                declared,
                path = %path,
                "request body exceeds max_request_body_size"
            );
            return served_response_with_identity(
                limits,
                status_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "413 Request Entity Too Large",
                ),
            );
        }
    }

    let mut internal = Request::new(parts.method, parts.uri);
    // Propagate the negotiated HTTP version (hyper reports HTTP/2 for TLS/ALPN h2,
    // prior-knowledge h2c, and h2c-upgraded requests alike). This is what the
    // `http.matchers.protocol` matcher keys off (Caddy's `r.Proto`).
    internal.version = parts.version;
    internal.headers = parts.headers;
    internal.remote_addr = remote_addr;
    internal.tls = tls;
    internal.tls_connection = tls_connection;
    internal.client_certificate = client_certificate;
    internal.sni = sni;
    if let Some(access_log) = &access_log {
        internal = internal.with_access_log(Arc::clone(access_log));
    }
    for (key, value) in proxy_vars {
        if key == "proxy_protocol.unix.remote" {
            internal.remote_addr_text = Some(value.clone());
        }
        internal.vars.insert(key.clone(), value.clone());
    }
    if let Some(local) = local_addr {
        // Caddy exposes `{http.request.local.*}`; the placeholder subset in `caddy-rs-http` does
        // not cover local addresses yet, so the server exposes them as request variables until
        // the HTTP crate adds the placeholders.
        internal
            .vars
            .insert("http.request.local".to_string(), local.to_string());
        internal.vars.insert(
            "http.request.local.host".to_string(),
            local.ip().to_string(),
        );
        internal.vars.insert(
            "http.request.local.port".to_string(),
            local.port().to_string(),
        );
    }
    // Streamed dispatch is used when:
    // * no handler in the route tree needs the buffered body (today only `reverse_proxy` does, and
    //   proxy request-body streaming is the T-PROXY-004 follow-up), and
    // * either a valid Content-Length was declared (hyper reads exactly that many bytes, so the
    //   declared-vs-limit check above is sufficient) or no body limit is configured.
    // A chunked body with a configured limit keeps the buffered path so the limit can still be
    // enforced *before* the handler runs (413 pre-dispatch, preserving T-HTTP-013 semantics);
    // buffering is bounded by the configured limit.
    let can_stream =
        !router.requires_buffered_request_body() && (declared_length.is_some() || limit.is_none());
    // Held until the response is produced: the buffered body stays in memory for the whole request.
    let mut buffered_reservation = BufferedBodyReservation::default();
    if !can_stream {
        // A declared length over the buffering ceiling is refused before a byte is read.
        if declared_length.is_some_and(|declared| declared > limits.buffered_body_limit()) {
            return served_response_with_identity(
                limits,
                status_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "413 Request Entity Too Large",
                ),
            );
        }
        // Compatibility/bounded path: handlers that consume the full body today (the reverse
        // proxy; T-PROXY-004 follow-up streams through it) and chunked bodies with a configured
        // limit are buffered, bounded per request by `buffered_body_limit` and across requests by
        // the process-wide buffered-body budget.
        let body = match read_body(
            body,
            limits.buffered_body_limit(),
            &mut buffered_reservation,
        )
        .await
        {
            Ok(body) => body,
            Err(BodyReadError::Overloaded) => {
                tracing::warn!(
                    path = %path,
                    "too many request bodies are buffered in memory; refusing with 503"
                );
                return served_response_with_identity(
                    limits,
                    status_response(StatusCode::SERVICE_UNAVAILABLE, "503 Service Unavailable"),
                );
            }
            Err(BodyReadError::TooLarge { limit }) => {
                tracing::debug!(
                    limit,
                    path = %path,
                    "request body exceeds max_request_body_size"
                );
                return served_response_with_identity(
                    limits,
                    status_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "413 Request Entity Too Large",
                    ),
                );
            }
            Err(BodyReadError::Read(error)) => {
                eprintln!("caddy-rs: cannot read request body: {error}");
                return served_response_with_identity(
                    limits,
                    status_response(StatusCode::BAD_REQUEST, "400 Bad Request"),
                );
            }
        };
        // Caddy's `bytes_read` is the actual bytes read from the transport: a buffered body was
        // read in full here, so count exactly its length.
        if let Some(access_log) = &access_log {
            access_log.request_bytes().set(body.len() as u64);
        }
        internal.body = body;
    } else {
        // Streaming path: the engine receives hyper's `Incoming` as a chunk stream and the server
        // never collects it. The limit is applied lazily by `RequestBody::with_limit`; the shared
        // byte counter records the actual bytes the handlers read.
        let mut stream = StreamingBody::from_hyper(body);
        if let Some(access_log) = &access_log {
            stream = stream.with_counter(access_log.request_bytes());
        }
        let mut body = RequestBody::streaming(stream).with_limit(limit);
        // SEC-MIN-RATE: enforce read_min_rate over the read_idle_timeout window (60 s default when
        // absent or `0`; inert when the configured window is negative). R2-R7, R10.
        if let (Some(rate), Some(window)) = (limits.read_min_rate, limits.read_min_rate_window()) {
            body = body.with_min_rate(rate, window, Instant::now());
        }
        internal = internal.with_streaming_body(body);
    }
    if let Some(alpn) = tls_alpn {
        internal
            .vars
            .insert("tls.alpn".to_string(), alpn.to_string());
    }
    // Caddy `PrepareRequest`: derive the trusted-proxy decision and effective client IP once for
    // the whole handler chain, before any handler runs.
    trusted_proxies.apply(&mut internal);

    let is_head = internal.method == http::Method::HEAD;
    match router.handle_upgradable(internal).await {
        Ok(ResponseOutcome::Response(response)) => {
            // SEC-MIN-RATE: enforce write_min_rate over the write_idle_timeout window (R2-R7, R10).
            let write_min_rate = limits
                .write_min_rate
                .zip(limits.write_min_rate_window())
                .map(|(rate, window)| (rate, window, Instant::now()));
            ServedResponse::Response(to_hyper_streaming_with_identity(
                response,
                is_head,
                &limits.server_identity,
                write_min_rate,
            ))
        }
        Ok(ResponseOutcome::Upgrade(upgraded)) => {
            let Some(on_upgrade) = on_upgrade else {
                eprintln!(
                    "caddy-rs: upstream switched protocols but the client connection cannot \
                     upgrade; serving 502"
                );
                return served_response_with_identity(
                    limits,
                    status_response(
                        StatusCode::BAD_GATEWAY,
                        "502 Bad Gateway: client connection cannot be upgraded",
                    ),
                );
            };
            // RFC 8441: the server answers the extended CONNECT with a 2xx response (no 101 and no
            // WebSocket handshake headers); hyper then keeps the h2 stream open and fulfils
            // `on_upgrade` with the duplex stream. Caddy does the same and deletes Upgrade,
            // Connection and Sec-WebSocket-Accept from the response.
            if extended_connect {
                let mut builder = hyper::Response::builder().status(StatusCode::OK);
                for (name, value) in &upgraded.headers {
                    let name_str = name.as_str();
                    if name_str.eq_ignore_ascii_case("connection")
                        || name_str.eq_ignore_ascii_case("upgrade")
                        || name_str.eq_ignore_ascii_case("sec-websocket-accept")
                        || name_str.eq_ignore_ascii_case("sec-websocket-protocol")
                        || name_str.eq_ignore_ascii_case("content-length")
                    {
                        continue;
                    }
                    builder = builder.header(name, value);
                }
                let response = builder.body(Body::empty()).unwrap_or_else(|error| {
                    eprintln!("caddy-rs: cannot build extended CONNECT response: {error}");
                    status_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "500 Internal Server Error",
                    )
                });
                return ServedResponse::Upgraded {
                    response,
                    tunnel: upgraded.tunnel,
                    on_upgrade,
                    extended_connect: true,
                };
            }
            // A 101 response has no body; hyper completes the client handshake when the response
            // carries the upgrade headers and status.
            let mut builder = hyper::Response::builder().status(upgraded.status);
            for (name, value) in &upgraded.headers {
                builder = builder.header(name, value);
            }
            let response = builder.body(Body::empty()).unwrap_or_else(|error| {
                eprintln!("caddy-rs: cannot build upgrade response: {error}");
                status_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "500 Internal Server Error",
                )
            });
            ServedResponse::Upgraded {
                response,
                tunnel: upgraded.tunnel,
                on_upgrade,
                extended_connect: false,
            }
        }
        Err(error) => {
            // Caddy writes the recommended HandlerError status (the error routes, when
            // configured, already had their chance inside the router).
            match error.handler_status() {
                Some(status) => served_response_with_identity(
                    limits,
                    status_response(status, status.canonical_reason().unwrap_or("error")),
                ),
                None => {
                    eprintln!("caddy-rs: handler error: {error}");
                    served_response_with_identity(
                        limits,
                        status_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "500 Internal Server Error",
                        ),
                    )
                }
            }
        }
    }
}

/// Declared request body size (`Content-Length`), when present and valid.
pub(crate) fn declared_content_length(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
}

/// Failure while consuming a request body.
enum BodyReadError {
    /// The configured body limit was exceeded.
    TooLarge { limit: u64 },
    /// The process-wide budget for buffered request bodies is exhausted.
    Overloaded,
    /// The transport failed while reading the body.
    Read(Box<dyn std::error::Error + Send + Sync>),
}

/// Collect a request body into one contiguous buffer, enforcing a byte limit and reserving every
/// byte against the process-wide buffered-body budget (see [`BUFFERED_BODY_BUDGET_BYTES`]).
///
/// Frames are copied straight into one growing buffer (no chunk list plus a second contiguous
/// copy), and the reservation is taken *before* the bytes are accepted, so a flood of in-flight
/// bodies is refused rather than allocated.
async fn read_body(
    mut body: Incoming,
    limit: u64,
    reservation: &mut BufferedBodyReservation,
) -> Result<Bytes, BodyReadError> {
    let mut buffer = bytes::BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| BodyReadError::Read(Box::new(error)))?;
        let Ok(data) = frame.into_data() else {
            continue; // trailers are not part of the body
        };
        if buffer.len() as u64 + data.len() as u64 > limit {
            return Err(BodyReadError::TooLarge { limit });
        }
        if !reservation.try_grow(data.len()) {
            return Err(BodyReadError::Overloaded);
        }
        buffer.extend_from_slice(&data);
    }
    Ok(buffer.freeze())
}

/// Convert a fully buffered internal response to a hyper response.
pub fn to_hyper(response: Response) -> hyper::Response<Body> {
    to_hyper_streaming(StreamingResponse::from_buffered(response))
}

/// Apply the configured server identity to a response's HTTP `Server` header
/// (caddy-rs extension, T-CONF-060).
///
/// Caddy sets the header before routing, so a handler may override it: an explicit `Server`
/// header is preserved here. `none` mode adds nothing, and an identity that is already present is
/// left alone (this runs on both the routed path and the pre-routing/error path).
pub(crate) fn apply_server_identity(
    response: &mut hyper::Response<Body>,
    identity: &caddy_rs_core::ResolvedIdentity,
) {
    if let Some(value) = identity.http_server_header.as_ref() {
        if !response.headers().contains_key(http::header::SERVER) {
            // Defensive: `ServerIdentity::parse` rejects every custom value that hyper cannot
            // store (`crates/core/src/identity.rs`, DIV-0126), so configuration load fails before
            // this point and this branch is unreachable from a real config. It is kept so a future
            // identity source cannot silently drop the header: skip the header (the old
            // behaviour) rather than fail the response.
            if let Ok(value) = http::HeaderValue::from_str(value) {
                response.headers_mut().insert(http::header::SERVER, value);
            }
        }
    }
}

/// Apply the configured identity to a response that the router did not produce.
///
/// Caddy writes its `Server` header before routing (oracle `server.go:631`), so even its own
/// synthetic responses (`413`, pre-routing redirects, `5xx`) carry it; caddy-rs used to stamp only
/// routed responses, which left those responses unidentifiable (DIV-0126). An explicit `Server`
/// header that a handler already set is preserved, so this is a no-op for routed responses.
fn response_with_identity(
    limits: &ServerLimits,
    mut response: hyper::Response<Body>,
) -> hyper::Response<Body> {
    apply_server_identity(&mut response, &limits.server_identity);
    response
}

/// Wrap a response built before the router ran in [`ServedResponse`], with the identity stamped.
fn served_response_with_identity(
    limits: &ServerLimits,
    response: hyper::Response<Body>,
) -> ServedResponse {
    ServedResponse::Response(response_with_identity(limits, response))
}

/// Convert an internal response and stamp the server identity onto it.
fn to_hyper_streaming_with_identity(
    response: StreamingResponse,
    head: bool,
    identity: &caddy_rs_core::ResolvedIdentity,
    write_min_rate: Option<(u64, std::time::Duration, Instant)>,
) -> hyper::Response<Body> {
    let mut response = to_hyper_streaming_for(response, head, write_min_rate);
    apply_server_identity(&mut response, identity);
    response
}

/// Convert an internal (possibly streaming) response to a hyper response, applying the framing
/// policy documented at the top of this module.
pub fn to_hyper_streaming(response: StreamingResponse) -> hyper::Response<Body> {
    to_hyper_streaming_for(response, false, None)
}

/// Convert an internal (possibly streaming) response to a hyper response, applying the framing
/// policy documented at the top of this module. A `HEAD` response carries no body by definition,
/// so its declared `Content-Length` (the length a GET would send, as Go's `ServeContent` reports
/// it) is kept even though the body is empty.
///
/// `write_min_rate`, when `Some((rate, window, start))`, attaches a min-rate deadline to the
/// response body so a slow client receiving the response is aborted once its credit is exhausted
/// (SEC-MIN-RATE R2-R7, R10). Wrapping preserves `exact_size`, so Content-Length handling is
/// unchanged.
pub fn to_hyper_streaming_for(
    response: StreamingResponse,
    head: bool,
    write_min_rate: Option<(u64, std::time::Duration, Instant)>,
) -> hyper::Response<Body> {
    let StreamingResponse {
        status,
        mut headers,
        mut body,
    } = response;

    // SEC-MIN-RATE: attach the write min-rate deadline before framing, so every frame handed to
    // hyper is checked against the deadline (R7). Wrapping preserves `exact_size` so Content-Length
    // handling is unchanged.
    if let Some((rate, window, start)) = write_min_rate {
        body = body.with_min_rate(rate, window, start);
    }

    let exact_size = body.exact_size();
    let declared = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    let keep_content_length = match (declared, exact_size) {
        (Some(_), Some(0)) if head => true,
        (Some(declared), Some(exact)) => declared == exact,
        _ => false,
    };
    if !keep_content_length {
        // Hyper will set a correct Content-Length for exact-size bodies and use chunked
        // (HTTP/1.1) or DATA frames (HTTP/2) for the rest.
        headers.remove(http::header::CONTENT_LENGTH);
    }

    let mut builder = hyper::Response::builder().status(status);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    builder.body(body).unwrap_or_else(|error| {
        eprintln!("caddy-rs: cannot build response: {error}");
        status_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "500 Internal Server Error",
        )
    })
}

fn status_response_owned(status: StatusCode, body: String) -> hyper::Response<Body> {
    hyper::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from_bytes(Bytes::from(body)))
        .expect("error response is valid")
}

fn status_response(status: StatusCode, body: &'static str) -> hyper::Response<Body> {
    hyper::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from_bytes(Bytes::from_static(body.as_bytes())))
        .expect("static error response is valid")
}

/// Type used for `service_fn` closures.
pub type ServiceResult = Result<hyper::Response<Body>, Infallible>;

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use http_body_util::BodyExt;

    #[cfg(feature = "http3")]
    fn h3_alias_parts(headers: &[(&str, &str)]) -> http::request::Parts {
        let mut builder = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://example.com/");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    #[cfg(feature = "http3")]
    async fn serve_h3_alias_case(buffered: bool) -> Bytes {
        let routes = serde_json::json!([{
            "handle": [{
                "handler": "static_response",
                "body": "alias={http.request.header.Remote_User};normal={http.request.header.Good-Header}"
            }]
        }]);
        let router = caddy_rs_http::RouterBuilder::new()
            .build(routes.as_array().unwrap())
            .unwrap();
        let limits = ServerLimits {
            expected_underscore_headers: Some(vec![("other_header".to_string(), false)]),
            ..ServerLimits::default()
        };
        let parts = h3_alias_parts(&[("Remote_User", "spoof"), ("Good-Header", "kept")]);
        let body = if buffered {
            H3RequestBody::Buffered(Bytes::new())
        } else {
            H3RequestBody::Streaming(
                StreamingBody::from_bytes(Bytes::new()),
                Arc::new(std::sync::atomic::AtomicU16::new(0)),
            )
        };
        let served = serve_internal_h3(
            &limits,
            Arc::new(router),
            parts,
            body,
            None,
            None,
            true,
            Some("h3"),
            Arc::new(ServerTrustedProxies::default()),
            None,
            None,
            None,
            None,
        )
        .await;
        match served {
            ServedResponse::Response(response) => {
                response.into_body().collect().await.unwrap().to_bytes()
            }
            ServedResponse::Upgraded { .. } => panic!("H3 upgrade is unsupported"),
        }
    }

    #[cfg(feature = "http3")]
    #[tokio::test]
    async fn h3_buffered_and_streaming_alias_headers_are_filtered() {
        let buffered = serve_h3_alias_case(true).await;
        assert_eq!(buffered, Bytes::from_static(b"alias=;normal=kept"));
        let streaming = serve_h3_alias_case(false).await;
        assert_eq!(streaming, Bytes::from_static(b"alias=;normal=kept"));
    }

    #[test]
    fn declared_content_length_parses_valid_headers_only() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(declared_content_length(&headers), None);

        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_static("1024"),
        );
        assert_eq!(declared_content_length(&headers), Some(1024));

        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_static("  42 "),
        );
        assert_eq!(declared_content_length(&headers), Some(42));

        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_static("not-a-number"),
        );
        assert_eq!(declared_content_length(&headers), None);
    }

    /// B2 round 2: a HEAD response has an empty body but must keep the declared `Content-Length`
    /// (Go sends the length GET would), while a 304 (no length staged) and GET keep their rules.
    #[tokio::test]
    async fn head_keeps_the_declared_content_length() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("big.bin"), vec![7u8; 700_000]).unwrap();
        let routes = serde_json::json!([{ "handle": [{
            "handler": "file_server", "root": dir.path().to_string_lossy(), "hide": []
        }]}]);
        let router = caddy_rs_http::RouterBuilder::new()
            .build(routes.as_array().unwrap())
            .unwrap();
        let send = |method: http::Method, etag: Option<HeaderValue>| {
            let router = &router;
            async move {
                let mut request = caddy_rs_http::Request::new(method, "/big.bin".parse().unwrap());
                if let Some(etag) = etag {
                    request.headers.insert(http::header::IF_NONE_MATCH, etag);
                }
                let Ok(ResponseOutcome::Response(response)) =
                    router.handle_upgradable(request).await
                else {
                    panic!("expected a response");
                };
                response
            }
        };
        let head = send(http::Method::HEAD, None).await;
        let etag = head.headers.get(http::header::ETAG).unwrap().clone();
        let converted = to_hyper_streaming_for(head, true, None);
        assert_eq!(
            converted.headers().get(http::header::CONTENT_LENGTH),
            Some(&HeaderValue::from_static("700000")),
            "HEAD must keep the length GET would send"
        );
        let not_modified = send(http::Method::GET, Some(etag)).await;
        assert_eq!(not_modified.status, StatusCode::NOT_MODIFIED);
        let converted = to_hyper_streaming_for(not_modified, false, None);
        assert!(!converted
            .headers()
            .contains_key(http::header::CONTENT_LENGTH));
        // A GET whose declared length disagrees with its (empty) body still loses the header.
        let mut mismatched = StreamingResponse::from_buffered(caddy_rs_http::Response::bytes(
            StatusCode::OK,
            "text/plain",
            Vec::<u8>::new(),
        ));
        mismatched
            .headers
            .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        let converted = to_hyper_streaming_for(mismatched, false, None);
        assert!(!converted
            .headers()
            .contains_key(http::header::CONTENT_LENGTH));
    }

    /// SEC-MEDIUM-HTTP B2 review: a streamed static file (over the 256 KiB threshold) must keep
    /// its `Content-Length` after `to_hyper_streaming`, like Go's `ServeContent`, for the full
    /// 200, a single-range 206 and a multipart 206; otherwise HTTP/1.1 falls back to chunked
    /// framing and HTTP/2/3 clients get no length.
    #[tokio::test]
    async fn streamed_static_files_keep_content_length_through_to_hyper_streaming() {
        let dir = tempfile::tempdir().unwrap();
        let content: Vec<u8> = (0..700_000usize).map(|index| (index % 251) as u8).collect();
        std::fs::write(dir.path().join("big.bin"), &content).unwrap();
        let routes = serde_json::json!([{ "handle": [{
            "handler": "file_server", "root": dir.path().to_string_lossy(), "hide": []
        }]}]);
        let router = caddy_rs_http::RouterBuilder::new()
            .build(routes.as_array().unwrap())
            .unwrap();

        for (range, status) in [
            (None, StatusCode::OK),
            (Some("bytes=5-399999"), StatusCode::PARTIAL_CONTENT),
            (
                Some("bytes=0-199999,300000-599999"),
                StatusCode::PARTIAL_CONTENT,
            ),
        ] {
            let mut request =
                caddy_rs_http::Request::new(http::Method::GET, "/big.bin".parse().unwrap());
            if let Some(range) = range {
                request
                    .headers
                    .insert(http::header::RANGE, HeaderValue::from_str(range).unwrap());
            }
            let Ok(ResponseOutcome::Response(response)) = router.handle_upgradable(request).await
            else {
                panic!("expected a response for {range:?}");
            };
            assert!(
                matches!(response.body, caddy_rs_http::Body::Stream(_)),
                "{range:?} must take the streaming path"
            );
            let hyper_response = to_hyper_streaming(response);
            assert_eq!(hyper_response.status(), status, "{range:?}");
            let declared = hyper_response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("Content-Length was dropped for {range:?}"));
            assert_eq!(
                hyper_response.body().exact_size(),
                Some(declared),
                "{range:?}"
            );
            let body = hyper_response.into_body().into_bytes().await.unwrap();
            assert_eq!(body.len() as u64, declared, "{range:?}");
        }
    }
}

/// Whether HTTP/2 extended CONNECT (RFC 8441) is enabled for this process.
///
/// Caddy v2.11.7 relies on Go's `net/http` HTTP/2 server, which (Go issue #71128) leaves
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL` unadvertised by default; operators must start the process
/// with `GODEBUG=http2xconnect=1` to turn it on. caddy-rs mirrors that exact gate: without it a
/// default server never advertises or accepts extended CONNECT.
pub(crate) fn http2_extended_connect_enabled() -> bool {
    std::env::var("GODEBUG")
        .map(|value| value.contains("http2xconnect=1"))
        .unwrap_or(false)
}

/// A fresh RFC 6455 `Sec-WebSocket-Key` for the HTTP/1.1 handshake to the upstream: base64 of 16
/// pseudo-random bytes. The key only needs to be unique per handshake; it is mixed from the clock
/// and a process counter because the server has no RNG dependency.
fn websocket_key() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0x9E37_79B1_85EB_CA87);
    let mut seed = COUNTER.fetch_add(0x9E37_79B1_85EB_CA87, Ordering::Relaxed)
        ^ std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(0);
    let mut key = [0_u8; 16];
    for chunk in key.chunks_mut(8) {
        seed = seed
            .wrapping_add(0x9E37_79B1_85EB_CA87)
            .rotate_left(17)
            .wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let value = seed ^ (seed >> 31);
        chunk.copy_from_slice(&value.to_le_bytes()[..chunk.len()]);
    }
    base64::engine::general_purpose::STANDARD.encode(key)
}
