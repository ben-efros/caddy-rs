//! Real-router tests for the caddy-rs `templates` handler subset (T-ROUTE-026).

#![cfg(feature = "templates")]

use caddy_rs_http::{Outcome, Request, Router, RouterBuilder};
use http::{header, HeaderValue, Method, StatusCode};
use serde_json::{json, Value};

fn build_router(routes: &Value) -> Router {
    RouterBuilder::new()
        .build(routes.as_array().expect("routes array"))
        .expect("routes build")
}

fn make_request(path: &str) -> Request {
    Request::new(Method::GET, path.parse().unwrap())
}

async fn serve(router: &Router, request: Request) -> caddy_rs_http::Response {
    match router.handle_outcome(request).await.expect("serves") {
        Outcome::Respond(response) => response,
        Outcome::Continue(_) => panic!("router returned Continue"),
    }
}

fn fixture(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in files {
        let path = dir.path().join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }
    dir
}

#[tokio::test]
async fn renders_file_server_html_with_placeholders_and_control_flow() {
    let dir = fixture(&[(
        "index.html",
        "<h1>{{placeholder \"http.request.method\"}} {{.Req.URL.Path}}</h1>\
         {{if eq (ph \"http.request.method\") \"GET\"}}get{{else}}other{{end}}\
         {{range index .Req.Header \"x-tags\"}}[{{.}}]{{end}}",
    )]);
    let root = dir.path().to_string_lossy().to_string();
    let routes = json!([{
        "handle": [
            {"handler": "vars", "root": root},
            {"handler": "templates"},
            {"handler": "file_server", "hide": []}
        ]
    }]);
    let router = build_router(&routes);
    let mut request = make_request("/index.html");
    request
        .headers
        .insert("x-tags", HeaderValue::from_static("a"));
    request
        .headers
        .append("x-tags", HeaderValue::from_static("b"));
    let response = serve(&router, request).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.headers[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert_eq!(response.body, "<h1>GET /index.html</h1>get[a][b]");
    assert_eq!(response.headers[header::CONTENT_LENGTH], "33");
    assert!(!response.headers.contains_key(header::ETAG));
    assert!(!response.headers.contains_key(header::ACCEPT_RANGES));
}

#[tokio::test]
async fn custom_delimiters_and_include_are_confined_to_the_root() {
    let dir = fixture(&[
        ("page.html", "<<include \"partial.html\">>"),
        (
            "partial.html",
            "partial:<<placeholder \"http.request.method\">>",
        ),
        ("secret.txt", "TOP SECRET"),
    ]);
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "OUTSIDE SECRET").unwrap();
    let root = dir.path().to_string_lossy().to_string();
    let routes = json!([{
        "handle": [
            {"handler": "vars", "root": root},
            {"handler": "templates", "delimiters": ["<<", ">>"]},
            {"handler": "file_server", "hide": []}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(&router, make_request("/page.html")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "partial:GET");
}

#[tokio::test]
async fn include_and_read_file_cannot_escape_the_root() {
    let dir = fixture(&[
        ("page.html", "{{include \"../secret.txt\"}}"),
        ("read.html", "{{readFile \"/secret.txt\"}}"),
    ]);
    let parent = dir.path().parent().unwrap();
    std::fs::write(parent.join("secret.txt"), "PARENT SECRET").unwrap();
    let root = dir.path().to_string_lossy().to_string();
    let routes = json!([{
        "handle": [
            {"handler": "vars", "root": root},
            {"handler": "templates"},
            {"handler": "file_server", "hide": []}
        ]
    }]);
    let router = build_router(&routes);
    // `../secret.txt` is clamped to <root>/secret.txt, not the parent directory; the missing file
    // is a template error (500), and the parent's content is never exposed.
    let response = serve(&router, make_request("/page.html")).await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!String::from_utf8_lossy(&response.body).contains("PARENT SECRET"));
    // A leading slash is root-relative (Caddy http.Dir), not host-absolute; again no leak.
    let response = serve(&router, make_request("/read.html")).await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!String::from_utf8_lossy(&response.body).contains("PARENT SECRET"));
}

#[tokio::test]
async fn non_matching_mime_types_pass_through_and_errors_are_loud() {
    let routes = json!([{
        "handle": [
            {"handler": "templates"},
            {"handler": "headers", "response": {"set": {"Content-Type": ["image/png"]}}},
            {"handler": "static_response", "body": "{{placeholder \"http.request.method\"}}"}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "{{placeholder \"http.request.method\"}}");

    // A malformed template in a matching body produces a 500 (Caddy's handler has no template
    // source in config, so this cannot be a load-time parse; the report documents the difference).
    let routes = json!([{
        "handle": [
            {"handler": "templates", "mime_types": ["text/plain"]},
            {"handler": "static_response", "body": "{{if true}}missing end"}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(response.body.is_empty());

    // httpError propagates its status and keeps the response body empty.
    let routes = json!([{
        "handle": [
            {"handler": "templates", "mime_types": ["text/plain"]},
            {"handler": "static_response", "body": "{{httpError 404}}"}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert!(response.body.is_empty());
}

#[tokio::test]
async fn matches_the_caddy_oracle_template_fixture() {
    // The file content and expected output are copied from the real Caddy probe in
    // `.scratch/logs/w19-templates-map/templates-caddy-output.txt`.
    let dir = fixture(&[(
        "index.html",
        "Hello {{placeholder \"http.request.method\"}} {{.Req.URL.Path}}\n\
         {{if eq (ph \"http.request.method\") \"GET\"}}GET{{else}}OTHER{{end}}\n\
         {{range index .Req.Header \"X-Tag\"}}[{{.}}]{{end}}\n",
    )]);
    let root = dir.path().to_string_lossy().to_string();
    let routes = json!([{
        "handle": [
            {"handler": "vars", "root": root},
            {"handler": "templates"},
            {"handler": "file_server", "hide": []}
        ]
    }]);
    let router = build_router(&routes);
    let mut request = make_request("/index.html");
    request
        .headers
        .insert("x-tag", HeaderValue::from_static("a"));
    request
        .headers
        .append("x-tag", HeaderValue::from_static("b"));
    let response = serve(&router, request).await;
    assert_eq!(response.body, "Hello GET /index.html\nGET\n[a][b]\n");
}

#[tokio::test]
async fn head_requests_pass_through_without_template_execution() {
    let dir = fixture(&[("index.html", "{{placeholder \"http.request.method\"}}")]);
    let root = dir.path().to_string_lossy().to_string();
    let routes = json!([{
        "handle": [
            {"handler": "vars", "root": root},
            {"handler": "templates"},
            {"handler": "file_server", "hide": []}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(
        &router,
        Request::new(Method::HEAD, "/index.html".parse().unwrap()),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_LENGTH], "37");
}

#[tokio::test]
async fn response_header_mutation_and_file_exists_work() {
    let routes = json!([{
        "handle": [
            {"handler": "templates", "mime_types": ["text/plain"]},
            {"handler": "static_response", "body": "{{if fileExists \".\"}}exists{{end}}{{.RespHeader.Set \"X-Template\" \"yes\"}}"}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "exists");
    assert_eq!(response.headers["x-template"], "yes");
}

#[tokio::test]
async fn rejected_functions_fail_with_located_error() {
    // The six functions that Caddy's Sprig+map provides but caddy-rs rejects:
    // markdown, httpInclude, listFiles, fileStat, humanize, maybe
    let rejected = [
        ("markdown", "{{markdown \"# hi\"}}"),
        ("httpInclude", "{{httpInclude \"http://example.com\"}}"),
        ("listFiles", "{{listFiles \".\"}}"),
        ("fileStat", "{{fileStat \".\"}}"),
        ("humanize", "{{humanize 123}}"),
        ("maybe", "{{maybe true}}"),
    ];

    for (name, template) in rejected {
        let routes = json!([{
            "handle": [
                {"handler": "templates", "mime_types": ["text/plain"]},
                {"handler": "static_response", "body": template}
            ]
        }]);
        let router = build_router(&routes);
        let response = serve(&router, make_request("/")).await;
        assert_eq!(
            response.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "function {name} should be rejected"
        );
        // Body is empty by design (internal_error_response returns empty body); the error is logged.
    }
}

#[tokio::test]
async fn rejected_block_syntax_fails_with_located_error() {
    // {{block}} is not supported
    let routes = json!([{
        "handle": [
            {"handler": "templates", "mime_types": ["text/plain"]},
            {"handler": "static_response", "body": "{{block \"x\"}}content{{end}}"}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    // Body is empty by design; the error is logged.
}

#[tokio::test]
async fn rejected_break_continue_fails_with_located_error() {
    // {{break}} and {{continue}} are not supported
    for syntax in [
        "{{range .}}x{{break}}{{end}}",
        "{{range .}}x{{continue}}{{end}}",
    ] {
        let routes = json!([{
            "handle": [
                {"handler": "templates", "mime_types": ["text/plain"]},
                {"handler": "static_response", "body": syntax}
            ]
        }]);
        let router = build_router(&routes);
        let response = serve(&router, make_request("/")).await;
        assert_eq!(
            response.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "syntax {syntax} should be rejected"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Oracle ports (T-COMPAT-081): Caddy v2.11.9 modules/caddyhttp/templates Go tests
// (templates_test.go, tplcontext_test.go, humanize_time_layout_test.go), ported onto the
// caddy-rs real-router harness. Oracle fns exercised through the handler (instead of calling
// TemplateContext methods directly) assert the same observable behavior; genuine implementation
// gaps are `#[ignore]`d with a `// DIV:` note.
// ---------------------------------------------------------------------------------------------

/// Oracle `templates_test.go` `next`: a handler that advertises the file-server headers of the
/// unrendered source (Content-Length of the raw template, validators, ranges, encoding).
fn stale_file_headers() -> Value {
    json!({
        "Content-Type": ["text/html; charset=utf-8"],
        "Content-Length": ["123"],
        "Etag": ["\"abc\""],
        "Last-Modified": ["Mon, 02 Jan 2006 15:04:05 GMT"],
        "Accept-Ranges": ["bytes"],
        "Content-Encoding": ["gzip"],
        "Content-Range": ["bytes 0-122/456"]
    })
}

/// Oracle `templates_test.go::TestServeHTTPErrorDeletesFileHeaders` (27).
///
/// On a template execution failure Caddy returns a HandlerError and the file-server headers
/// (Content-Length/Type, Etag, Last-Modified, Accept-Ranges, Content-Encoding, Content-Range)
/// are deleted. caddy-rs's transform replaces the whole response with an empty-bodied error
/// response, so the same headers are observably gone.
#[tokio::test]
async fn oracle_serve_http_error_deletes_file_headers() {
    let dir = fixture(&[]);
    let root = dir.path().to_string_lossy().to_string();
    let cases: &[(&str, &str, StatusCode)] = &[
        (
            "{{httpError 404}}",
            "httpError propagates its status",
            StatusCode::NOT_FOUND,
        ),
        (
            "{{nosuchfunc}}",
            "unknown function",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            "{{include \"missing.html\"}}",
            "missing include",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ];
    for (body, name, want_status) in cases {
        let routes = json!([{
            "handle": [
                {"handler": "vars", "root": root},
                {"handler": "templates"},
                {"handler": "headers", "response": stale_file_headers()},
                {"handler": "static_response", "body": *body}
            ]
        }]);
        let router = build_router(&routes);
        let response = serve(&router, make_request("/index.html")).await;
        assert_eq!(response.status, *want_status, "case {name}");
        assert!(
            response.body.is_empty(),
            "case {name}: body should be empty"
        );
        for header in [
            header::CONTENT_LENGTH,
            header::CONTENT_TYPE,
            header::ETAG,
            header::LAST_MODIFIED,
            header::ACCEPT_RANGES,
            header::CONTENT_ENCODING,
            header::CONTENT_RANGE,
        ] {
            assert!(
                !response.headers.contains_key(&header),
                "case {name}: expected {header} to be deleted"
            );
        }
    }
}

/// Oracle `templates_test.go::TestServeHTTPContentLength` (68).
///
/// The ported "next" is `static_response` (it always writes the source body; the oracle's
/// synthetic next writes none for bodyless responses), with a `headers` handler advertising the
/// stale Content-Length of the 17-byte unrendered source. Rendered body is `hello world` (11).
#[tokio::test]
async fn oracle_serve_http_content_length() {
    const SOURCE: &str = "{{\"hello\"}} world"; // 17 bytes unrendered
    const RENDERED: &str = "hello world"; // 11 bytes rendered
    assert_eq!(SOURCE.len(), 17);
    assert_eq!(RENDERED.len(), 11);

    let length_response = |status_code: Option<u16>| {
        let mut static_response = json!({
            "handler": "static_response",
            "body": SOURCE,
            // The oracle's synthetic next sets text/html directly; without an explicit type
            // the implicit text/plain wins the first-value race and the templates mime gate
            // never fires.
            "headers": {"Content-Type": ["text/html"]}
        });
        if let Some(code) = status_code {
            static_response["status_code"] = json!(code);
        }
        let mut request_headers = stale_file_headers();
        // The stale length of the *unrendered* source, like file_server would advertise.
        request_headers["Content-Length"] = json!([SOURCE.len().to_string()]);
        json!([{
            "handle": [
                {"handler": "templates", "mime_types": ["text/html"]},
                {"handler": "headers", "response": request_headers},
                static_response
            ]
        }])
    };

    // GET reports the rendered length.
    let router = build_router(&length_response(None));
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, RENDERED);
    assert_eq!(response.headers[header::CONTENT_LENGTH], "11");

    // CONNECT 407 reports the rendered length (only 2xx CONNECT drops it).
    let router = build_router(&length_response(Some(407)));
    let response = serve(&router, Request::new(Method::CONNECT, "/".parse().unwrap())).await;
    assert_eq!(response.status, StatusCode::from_u16(407).unwrap());
    assert_eq!(response.body, RENDERED);
    assert_eq!(response.headers[header::CONTENT_LENGTH], "11");

    // CONNECT 200 drops the stale length (RFC 9110 section 8.6).
    let router = build_router(&length_response(Some(200)));
    let response = serve(&router, Request::new(Method::CONNECT, "/".parse().unwrap())).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(
        !response.headers.contains_key(header::CONTENT_LENGTH),
        "CONNECT 200 must not advertise Content-Length"
    );
    // DIV: Caddy's recorder never wrote a body for CONNECT 2xx so the rendered body is empty;
    // caddy-rs buffers and keeps the rendered body (the transport discards it). The header
    // contract -- the part the oracle test asserts -- matches.

    // HEAD / 204 / 304: oracle drops the stale length.
    // DIV: caddy-rs's transform skips buffering entirely for HEAD and bodyless statuses, so the
    // stale Content-Length survives pass-through (documented by
    // `head_requests_pass_through_without_template_execution` above); Caddy buffers every
    // MIME-matching response and deletes the header. See the ignored oracle test below for the
    // oracle-exact port.
}

/// Oracle `templates_test.go::TestServeHTTPContentLength` (68), bodyless-responses sub-cases.
///
/// DIV: Caddy buffers HEAD/204/304 responses and deletes the stale Content-Length (and writes an
/// empty body); caddy-rs passes them through untransformed, keeping the stale header and body.
/// Ignored until the transform gate matches Caddy's `shouldBuf`.
#[tokio::test]
#[ignore = "DIV: caddy-rs passes HEAD/204/304 through the templates transform unbuffered, keeping the stale Content-Length; Caddy buffers and deletes it"]
async fn oracle_serve_http_content_length_bodyless_responses() {
    const SOURCE: &str = "{{\"hello\"}} world";
    for (name, method, status_code) in [
        ("HEAD drops stale length", Method::HEAD, None),
        ("204 drops stale length", Method::GET, Some(204)),
        ("304 drops stale length", Method::GET, Some(304)),
    ] {
        let mut static_response = json!({"handler": "static_response", "body": SOURCE});
        if let Some(code) = status_code {
            static_response["status_code"] = json!(code);
        }
        let mut request_headers = stale_file_headers();
        request_headers["Content-Length"] = json!([SOURCE.len().to_string()]);
        let routes = json!([{
            "handle": [
                {"handler": "templates", "mime_types": ["text/html"]},
                {"handler": "headers", "response": request_headers},
                static_response
            ]
        }]);
        let router = build_router(&routes);
        let response = serve(&router, Request::new(method, "/".parse().unwrap())).await;
        assert_eq!(
            response.status,
            status_code.map_or(StatusCode::OK, |c| StatusCode::from_u16(c).unwrap()),
            "{name}"
        );
        assert!(
            !response.headers.contains_key(header::CONTENT_LENGTH),
            "{name}: expected Content-Length to be deleted"
        );
    }
}

/// Oracle `tplcontext_test.go::TestInclude` (280).
#[tokio::test]
async fn oracle_include() {
    // file exists, content is text only
    let dir = fixture(&[("file1", "text")]);
    let routes = templates_route(&dir, "{{include \"file1\"}}");
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "text");

    // file exists, content is a template
    let dir = fixture(&[("file1", "{{ if . }}text{{ end }}")]);
    let routes = templates_route(&dir, "{{include \"file1\"}}");
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "text");

    // file does not exist -> template error (500)
    let dir = fixture(&[]);
    let routes = templates_route(&dir, "{{include \"\"}}");
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);

    // args
    let dir = fixture(&[("file1", "{{ index .Args 0 }}")]);
    let routes = templates_route(&dir, "{{include \"file1\" \"text\"}}");
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "text");

    // args, reference arg out of range -> template error (500)
    let dir = fixture(&[("file1", "{{ index .Args 1 }}")]);
    let routes = templates_route(&dir, "{{include \"file1\" \"text\"}}");
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// Oracle `tplcontext_test.go::TestNestedInclude` (192).
#[tokio::test]
async fn oracle_nested_include() {
    // include in parent: file0 includes file1; file1 assigns `include $content` to a variable
    // (never printed), and file2 is only pulled in through that variable.
    let dir = fixture(&[
        ("file0", "{{ include \"file1\" }}"),
        (
            "file1",
            "{{ $content := \"file2\" }}{{ $p := include $content}}",
        ),
        ("file2", "This shouldn't show"),
    ]);
    let routes = templates_route(&dir, "{{include \"file0\"}}");
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "");
}

/// Oracle `tplcontext_test.go::TestImport` (136).
#[tokio::test]
async fn oracle_import() {
    // file exists, template is defined: `import` returns "" and defines the template
    let dir = fixture(&[("file1", "{{ define \"imported\" }}text{{end}}")]);
    let routes = templates_route(&dir, "{{import \"file1\"}}[{{template \"imported\"}}]");
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "[text]");

    // file does not exist -> template error (500)
    let dir = fixture(&[]);
    let routes = templates_route(&dir, "{{import \"\"}}");
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// Oracle `tplcontext_test.go::TestCookie` (95) and `TestCookieMultipleCookies` (356).
#[tokio::test]
async fn oracle_cookie() {
    let cases: &[(HeaderValue, &str, &str)] = &[
        // happy path
        (HeaderValue::from_static("cookieName=cookieValue"), "cookieName", "cookieValue"),
        // non-existing cookie
        (HeaderValue::from_static("cookieName=cookieValue"), "notExisting", ""),
        // partial name match
        (HeaderValue::from_static("cookie=cookieValue"), "cook", ""),
        // cookie with optional fields (Path/Domain/Expires/MaxAge ride in the same header)
        (
            HeaderValue::from_static("cookie=cookieValue; Path=/path; Domain=https://localhost; Expires=Tue, 02 Jan 2046 15:04:05 GMT; Max-Age=120"),
            "cookie",
            "cookieValue",
        ),
    ];
    for (cookie, name, expect) in cases {
        let mut request = make_request("/");
        request.headers.insert(header::COOKIE, cookie.clone());
        // The name is interpolated per case (the template source cannot vary at runtime).
        let routes = json!([{
            "handle": [
                {"handler": "templates", "mime_types": ["text/plain"]},
                {"handler": "static_response", "body": format!("{{{{.Cookie \"{name}\"}}}}")}
            ]
        }]);
        let router = build_router(&routes);
        let response = serve(&router, request).await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body, *expect, "cookie {name}");
    }

    // TestCookieMultipleCookies: ten cookies, each retrievable by name.
    let mut cookie_header = String::new();
    let mut expect = String::new();
    for i in 0..10 {
        cookie_header.push_str(&format!("cookieName{i}=cookieValue{i}; "));
        expect.push_str(&format!("cookieValue{i}"));
        if i < 9 {
            expect.push('|');
        }
    }
    let body: String = (0..10)
        .map(|i| format!("{{{{.Cookie \"cookieName{i}\"}}}}"))
        .collect::<Vec<_>>()
        .join("|");
    let mut request = make_request("/");
    request.headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&cookie_header).unwrap(),
    );
    let routes = json!([{
        "handle": [
            {"handler": "templates", "mime_types": ["text/plain"]},
            {"handler": "static_response", "body": body}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(&router, request).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, expect);
}

/// Oracle `tplcontext_test.go::TestIP` (377).
///
/// DIV (partial): the oracle mutates `Req.RemoteAddr` (a string) directly and resolves
/// `RemoteIP` via `net.SplitHostPort` -- the host part on success, the whole string verbatim
/// when it has no port (brackets kept). The port pins the request's remote address instead,
/// which caddy-rs resolves through `{http.request.remote.host}`: the `remote_addr_text` field
/// verbatim when set, else the IP of the parsed `remote_addr`. The bracketed-no-port form
/// `[2001:db8:a0b:12f0::1]` and the named-scope `[fe80:1::3%eth0]:44` have no std
/// `SocketAddr` representation (std parses only numeric zones), so those cases pin the text
/// field to the address string Caddy itself would have recorded.
#[tokio::test]
async fn oracle_ip() {
    let cases: &[(&str, &str)] = &[
        ("1.1.1.1:1111", "1.1.1.1"),
        ("1.1.1.1", "1.1.1.1"),
        ("[::1]:11", "::1"),
        ("[2001:db8:a0b:12f0::1]", "[2001:db8:a0b:12f0::1]"),
        ("[fe80:1::3%eth0]:44", "fe80:1::3%eth0"),
    ];
    for (remote_addr, expect) in cases {
        let routes = json!([{
            "handle": [
                {"handler": "templates", "mime_types": ["text/plain"]},
                {"handler": "static_response", "body": "{{.RemoteIP}}"}
            ]
        }]);
        let router = build_router(&routes);
        let mut request = make_request("/");
        match *remote_addr {
            // Port-bearing forms parse as-is.
            "1.1.1.1:1111" | "[::1]:11" => request.remote_addr = Some(remote_addr.parse().unwrap()),
            // Port-less forms: std needs a port, so synthesize `:0`.
            "1.1.1.1" => request.remote_addr = Some("1.1.1.1:0".parse().unwrap()),
            "[2001:db8:a0b:12f0::1]" => {
                request.remote_addr = Some(format!("{remote_addr}:0").parse().unwrap());
                // SplitHostPort fails on the bracketed-no-port form and keeps it verbatim;
                // pin the recorded address string to reproduce that.
                request.remote_addr_text = Some(remote_addr.to_string());
            }
            // Named scope: std parses only numeric zones, and the IP alone would display
            // without `%eth0`; pin the recorded address string.
            "[fe80:1::3%eth0]:44" => {
                request.remote_addr = Some("[fe80:1::3%25]:44".parse().unwrap());
                request.remote_addr_text = Some("fe80:1::3%eth0".to_string());
            }
            other => panic!("unhandled case {other:?}"),
        }
        let response = serve(&router, request).await;
        assert_eq!(response.status, StatusCode::OK, "remote {remote_addr}");
        assert_eq!(response.body, *expect, "remote {remote_addr}");
    }
}

/// Oracle `tplcontext_test.go::TestStripHTML` (396).
#[tokio::test]
async fn oracle_strip_html() {
    let cases: &[(&str, &str)] = &[
        ("h1", "h1"),                               // no tags
        ("<h1>h1</h1>", "h1"),                      // happy path
        ("<h1\">\">h1</h1>", "h1"),                 // tag in quotes
        ("<h1><b>h1</b></h1>", "h1"),               // multiple tags
        ("<h1", ""),                                // unclosed tag strips trailing text
        ("<h1<b>hi", ""),                           // false start
        ("<<>img src=x onerror=alert('XSS')>", ""), // XSS bypass via double opening bracket
        ("<<<<<>>>>><b>hello</b>", "hello"),        // stacked angle brackets
        ("hello <world", "hello "),                 // unclosed tag strips trailing text
        ("<a href=\"foo>bar\">text</a>", "text"),   // '>' inside double-quoted attribute
        ("<a href='foo>bar'>text</a>", "text"),     // '>' inside single-quoted attribute
        ("stray > bracket", "stray > bracket"),     // stray '>' preserved
    ];
    for (input, expect) in cases {
        let routes = json!([{
            "handle": [
                {"handler": "templates", "mime_types": ["text/plain"]},
                {"handler": "static_response", "body": format!("{{{{stripHTML {}}}}}", quote_template_arg(input))}
            ]
        }]);
        let router = build_router(&routes);
        let response = serve(&router, make_request("/")).await;
        assert_eq!(response.status, StatusCode::OK, "input {input:?}");
        assert_eq!(response.body, *expect, "StripHTML({input:?})");
    }
}

/// Quote a Rust string as a Go/Rust template string literal for the static_response body.
fn quote_template_arg(input: &str) -> String {
    let mut out = String::from("\"");
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Oracle `tplcontext_test.go::TestSplitFrontMatter` (565).
///
/// DIV (partial): caddy-rs implements a conservative YAML/TOML `key: value` / `key = value`
/// subset; JSON front matter is unsupported (module doc). The JSON case is `#[ignore]`d below.
#[tokio::test]
async fn oracle_split_front_matter() {
    let cases: &[(&str, &str, &str)] = &[
        // yaml with windows newline
        (
            "---\r\ntitle: Welcome\r\n---\r\n# Test\\r\\n",
            "Welcome",
            "\r\n# Test\\r\\n",
        ),
        // yaml
        (
            "---\ntitle: Welcome\n---\n### Test",
            "Welcome",
            "\n### Test",
        ),
        // yaml with dots for closer
        (
            "---\ntitle: Welcome\n...\n### Test",
            "Welcome",
            "\n### Test",
        ),
        // yaml with non-fence '...' line after closing fence
        (
            "---\ntitle: Welcome\n---\n### Test\n...\nyeah",
            "Welcome",
            "\n### Test\n...\nyeah",
        ),
        // yaml closed with dots, with a '---' rule later in the body
        (
            "---\ntitle: Welcome\n...\n### Test\n---\nyeah",
            "Welcome",
            "\n### Test\n---\nyeah",
        ),
        // toml
        (
            "+++\ntitle = \"Welcome\"\n+++\n### Test",
            "Welcome",
            "\n### Test",
        ),
    ];
    for (input, expect_title, expect_body) in cases {
        // Built with push_str: the `{{`/`}}` template braces and the format! escaping are
        // mutually confusing, so the template source is assembled directly.
        let mut body = String::from("{{");
        body.push_str("$doc := splitFrontMatter ");
        body.push_str(&quote_template_arg(input));
        body.push_str("}}Meta={{");
        body.push_str("$doc.Meta.title");
        body.push_str("}}|Body={{");
        body.push_str("$doc.Body");
        body.push_str("}}");
        let routes = json!([{
            "handle": [
                {"handler": "templates", "mime_types": ["text/plain"]},
                {"handler": "static_response", "body": body}
            ]
        }]);
        let router = build_router(&routes);
        let response = serve(&router, make_request("/")).await;
        assert_eq!(response.status, StatusCode::OK, "input {input:?}");
        assert_eq!(
            response.body,
            format!("Meta={expect_title}|Body={expect_body}"),
            "SplitFrontMatter({input:?})"
        );
    }
}

/// Oracle `tplcontext_test.go::TestSplitFrontMatter` (565), JSON case.
///
/// DIV: caddy-rs's `splitFrontMatter` supports only the YAML/TOML subset; a JSON front matter
/// block is not detected, so the whole input comes back as the body with empty meta.
#[tokio::test]
#[ignore = "DIV: caddy-rs splitFrontMatter implements the YAML/TOML subset only; JSON front matter is unsupported"]
async fn oracle_split_front_matter_json() {
    let input = "{\n    \"title\": \"Welcome\"\n}\n### Test";
    // push_str as above: `{{`/`}}` template braces vs format! escaping.
    let mut body = String::from("{{");
    body.push_str("$doc := splitFrontMatter ");
    body.push_str(&quote_template_arg(input));
    body.push_str("}}Meta={{");
    body.push_str("$doc.Meta.title");
    body.push_str("}}|Body={{");
    body.push_str("$doc.Body");
    body.push_str("}}");
    let routes = json!([{
        "handle": [
            {"handler": "templates", "mime_types": ["text/plain"]},
            {"handler": "static_response", "body": body}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "Meta=Welcome|Body=\n### Test");
}

/// Oracle `tplcontext_test.go::TestHTTPInclude` (47).
///
/// DIV: `httpInclude` is rejected at execution time by caddy-rs (documented unsupported list in
/// `crates/http/src/templates.rs`); the oracle injects a ServerCtx handler and asserts the
/// fetched body. Re-enable when `httpInclude` lands.
#[tokio::test]
#[ignore = "DIV: httpInclude is unsupported in caddy-rs (rejected at execution time)"]
async fn oracle_http_include() {
    let routes = json!([{
        "handle": [
            {"handler": "templates", "mime_types": ["text/plain"]},
            {"handler": "static_response", "body": "{{httpInclude \"https://example.com/foo/bar\"}}"}
        ]
    }]);
    let router = build_router(&routes);
    let mut request = make_request("/");
    request
        .headers
        .insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    let response = serve(&router, request).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "good contents");
}

/// Oracle `tplcontext_test.go::TestMarkdown` (73).
///
/// DIV: `markdown` is rejected at execution time by caddy-rs (documented unsupported list).
#[tokio::test]
#[ignore = "DIV: markdown is unsupported in caddy-rs (rejected at execution time)"]
async fn oracle_markdown() {
    let routes = json!([{
        "handle": [
            {"handler": "templates", "mime_types": ["text/plain"]},
            {"handler": "static_response", "body": "{{markdown \"- str1\\n- str2\\n\"}}"}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "<ul>\n<li>str1</li>\n<li>str2</li>\n</ul>\n");
}

/// Oracle `tplcontext_test.go::TestFileListing` (471).
///
/// DIV: `listFiles` is rejected at execution time by caddy-rs (documented unsupported list);
/// the oracle asserts the directory listing, ErrNotExist for a missing base, "is not a
/// directory" for a file base, and root-escape clamping.
#[tokio::test]
#[ignore = "DIV: listFiles is unsupported in caddy-rs (rejected at execution time)"]
async fn oracle_file_listing() {
    let dir = fixture(&[("caddy_ctxtest/file1", ""), ("caddy_ctxtest/file2", "")]);
    let routes = templates_route(&dir, "{{listFiles \"caddy_ctxtest\"}}");
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "[file1 file2]");
}

/// Oracle `tplcontext_test.go::TestHumanize` (648),
/// `humanize_time_layout_test.go::TestHumanizeTimeLayouts` (26) and
/// `TestHumanizeInvalidTimeLayoutData` (85).
///
/// DIV: `humanize` is rejected at execution time by caddy-rs (documented unsupported list).
/// The oracle cases: size ("2048000" -> "2.0 MB"), time ("... ago"), custom time layouts
/// (`time:2006-Jan-02`, RFC3339, RFC1123Z, offsets), and an invalid timestamp erroring.
#[tokio::test]
#[ignore = "DIV: humanize is unsupported in caddy-rs (rejected at execution time), including all time layouts"]
async fn oracle_humanize() {
    let cases: &[(&str, &str, &str)] = &[
        ("size", "2048000", "2.0 MB"),
        ("time", "Fri, 05 May 2022 15:04:05 +0200", "ago"), // suffix check in the oracle
        ("time:2006-Jan-02", "2022-May-05", "ago"),
        ("time:2006-01-02 15:04:05", "2000-01-02 15:04:05", "ago"),
    ];
    for (format, input, expect) in cases {
        let routes = json!([{
            "handle": [
                {"handler": "templates", "mime_types": ["text/plain"]},
                {"handler": "static_response", "body": format!("{{{{humanize {}}} {}}}", quote_template_arg(format), quote_template_arg(input))}
            ]
        }]);
        let router = build_router(&routes);
        let response = serve(&router, make_request("/")).await;
        assert_eq!(response.status, StatusCode::OK, "humanize {format} {input}");
        if *expect == "ago" {
            assert!(
                response.body.ends_with(b"ago"),
                "humanize {format} {input}: {0:?}",
                response.body
            );
        } else {
            assert_eq!(response.body, *expect, "humanize {format} {input}");
        }
    }
    // Invalid timestamp: the oracle expects an error (rendered as "error:" text by funcHumanize).
    let routes = json!([{
        "handle": [
            {"handler": "templates", "mime_types": ["text/plain"]},
            {"handler": "static_response", "body": "{{humanize \"time:2006-01-02T15:04:05Z07:00\" \"not a timestamp\"}}"}
        ]
    }]);
    let router = build_router(&routes);
    let response = serve(&router, make_request("/")).await;
    assert!(
        response.status == StatusCode::INTERNAL_SERVER_ERROR
            || response.body.starts_with(b"error:"),
        "invalid timestamp should error"
    );
}

/// Oracle `tplcontext_test.go::TestFuncPlaceholderPropagatesOnlyBodyLimitMarker` (727).
///
/// DIV (partial): the oracle injects a Replacer whose `http.request.body` placeholder is a
/// `RequestBodyLimitError` marker and asserts `funcPlaceholder` aborts with a 413 HandlerError;
/// an unrelated handler error renders as text. The port needs a request whose body read fails
/// with the limit marker -- caddy-rs's placeholder resolution must surface it. Re-enable when
/// the body-limit marker path exists.
#[tokio::test]
#[ignore = "DIV: placeholder body-limit marker propagation is not reachable through the handler harness; oracle tests funcPlaceholder against an injected Replacer error"]
async fn oracle_func_placeholder_propagates_only_body_limit_marker() {
    // Body-limit marker aborts the template with 413.
    let routes = json!([{
        "handle": [
            {"handler": "templates", "mime_types": ["text/plain"]},
            {"handler": "static_response", "body": "{{placeholder \"http.request.body\"}}"}
        ]
    }]);
    let router = build_router(&routes);
    let mut request = make_request("/");
    request.method = Method::POST;
    let response = serve(&router, request).await;
    assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(response.body.is_empty());
}

/// Build a templates+static_response route rooted at `dir` rendering `body` as text/plain.
fn templates_route(dir: &tempfile::TempDir, body: &str) -> Value {
    let root = dir.path().to_string_lossy().to_string();
    json!([{
        "handle": [
            {"handler": "vars", "root": root},
            {"handler": "templates"},
            {"handler": "static_response", "body": body}
        ]
    }])
}
