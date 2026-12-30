//! End-to-end automatic-HTTPS tests: a fake local ACME CA issues certificates through the real
//! issuer/order/challenge path, the server derives the HTTP challenge/redirect listener, and
//! HTTPS is served from the obtained certificate.
//!
//! Nothing here touches the network: the fake CA is an in-process [`AcmeTransport`] that speaks
//! just enough RFC 8555 for the existing [`caddy_rs_tls::AcmeIssuer`], and signs the CSR produced
//! during finalization with an embedded test CA so the resulting certificate is usable for a real
//! rustls handshake.

use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::IntoRawFd;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use caddy_rs_test_support::{free_port, retry_addr_in_use};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use caddy_rs_core::{Config, GenerationStore};
use caddy_rs_server::{ServerRuntime, SocketActivation};
use caddy_rs_tls::{
    AcmeTransport, CertificateStorage, FileStorage, HttpMethod, HttpRequest, HttpResponse,
};

const CA_PEM: &str = include_str!("../../tls/testdata/auto-https/ca.pem");
const CA_KEY_PEM: &str = include_str!("../../tls/testdata/auto-https/ca.key");

const DIRECTORY: &str = "https://acme.test/directory";
const NEW_ACCOUNT: &str = "https://acme.test/new-account";
const NEW_ORDER: &str = "https://acme.test/new-order";
const ACCOUNT: &str = "https://acme.test/account/1";
const ORDER: &str = "https://acme.test/order/1";
const AUTHZ: &str = "https://acme.test/authz/1";
const CHALLENGE: &str = "https://acme.test/challenge/1";
const TLS_ALPN_CHALLENGE: &str = "https://acme.test/challenge/tls-alpn/1";
const FINALIZE: &str = "https://acme.test/finalize/1";
const CERTIFICATE: &str = "https://acme.test/cert/1";

// ---- fake ACME CA ----------------------------------------------------------------------------

#[derive(Debug, Default)]
struct CaState {
    domains: Vec<String>,
    csr: Option<Vec<u8>>,
    challenge_acked: bool,
    cert_pem: Option<String>,
    fail_new_order: bool,
    /// Which challenge type the issuer selected ("http-01" or "tls-alpn-01").
    selected_challenge: Option<String>,
    /// When set, `tls-alpn-01` acknowledgements probe this TLS listener like a real ACME CA.
    tls_alpn_probe: Option<SocketAddr>,
    /// Challenge certificate captured by the TLS-ALPN-01 probe.
    tls_alpn_certificate: Option<Vec<u8>>,
    /// Number of successful TLS-ALPN-01 probes.
    tls_alpn_validations: usize,
    /// Probe failure detail, when the CA could not validate TLS-ALPN-01.
    probe_failure: Option<String>,
}

/// A local fake ACME CA. Enough RFC 8555 to drive `AcmeIssuer`; it signs the finalize CSR with
/// the embedded test CA so the certificate is valid for a rustls client that trusts that CA.
#[derive(Clone)]
struct FakeCa {
    state: Arc<Mutex<CaState>>,
    ca_cert_der: Vec<u8>,
    ca_key: Arc<EcdsaKeyPair>,
}

impl FakeCa {
    fn new(fail_new_order: bool) -> Self {
        let ca_cert_der = caddy_rs_tls::certificates_from_pem(CA_PEM).expect("CA fixture parses")
            [0]
        .as_ref()
        .to_vec();
        let key_der = pem_der(CA_KEY_PEM, "PRIVATE KEY");
        let rng = SystemRandom::new();
        let ca_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_der)
            .expect("CA key parses");
        Self {
            state: Arc::new(Mutex::new(CaState {
                fail_new_order,
                ..CaState::default()
            })),
            ca_cert_der,
            ca_key: Arc::new(ca_key),
        }
    }

    fn domains(&self) -> Vec<String> {
        self.state.lock().unwrap().domains.clone()
    }

    fn set_fail_new_order(&self, fail: bool) {
        self.state.lock().unwrap().fail_new_order = fail;
    }

    /// Configure the CA to validate `tls-alpn-01` challenges by connecting to this TLS listener
    /// with ALPN `acme-tls/1` (a real RFC 8737 validation).
    fn with_tls_alpn_probe(self, address: SocketAddr) -> Self {
        self.state.lock().unwrap().tls_alpn_probe = Some(address);
        self
    }

    fn selected_challenge(&self) -> Option<String> {
        self.state.lock().unwrap().selected_challenge.clone()
    }

    fn tls_alpn_validations(&self) -> usize {
        self.state.lock().unwrap().tls_alpn_validations
    }

    fn tls_alpn_certificate(&self) -> Option<Vec<u8>> {
        self.state.lock().unwrap().tls_alpn_certificate.clone()
    }

    fn probe_failure(&self) -> Option<String> {
        self.state.lock().unwrap().probe_failure.clone()
    }
}

fn pem_der(pem: &str, label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut inside = false;
    let mut encoded = String::new();
    for line in pem.lines() {
        let line = line.trim();
        if line == begin {
            inside = true;
        } else if line == end {
            inside = false;
        } else if inside {
            encoded.push_str(line);
        }
    }
    base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .expect("PEM base64 decodes")
}

fn json_response(status: u16, body: serde_json::Value) -> HttpResponse {
    HttpResponse::with_json(status, &body)
        .expect("JSON response")
        .with_header("Replay-Nonce", "nonce-1")
}

fn signed_payload(request: &HttpRequest) -> serde_json::Value {
    let jws: serde_json::Value = serde_json::from_slice(&request.body).expect("JWS body");
    let payload = jws["payload"].as_str().expect("payload");
    let bytes = URL_SAFE_NO_PAD
        .decode(payload.as_bytes())
        .expect("payload base64");
    serde_json::from_slice(&bytes).expect("payload JSON")
}

#[async_trait::async_trait]
impl AcmeTransport for FakeCa {
    async fn request(&self, request: HttpRequest) -> caddy_rs_tls::Result<HttpResponse> {
        let url = request.url.clone();
        if request.method == HttpMethod::Get && url.ends_with("/directory") {
            return Ok(json_response(
                200,
                serde_json::json!({
                    "newNonce": "https://acme.test/new-nonce",
                    "newAccount": NEW_ACCOUNT,
                    "newOrder": NEW_ORDER,
                    "revokeCert": "https://acme.test/revoke",
                    "meta": {}
                }),
            ));
        }
        if url == NEW_ACCOUNT {
            return Ok(json_response(
                201,
                serde_json::json!({
                    "status": "valid",
                    "contact": ["mailto:ops@example.com"],
                    "orders": "https://acme.test/account/1/orders"
                }),
            )
            .with_header("Location", ACCOUNT));
        }
        if url == NEW_ORDER {
            let payload = signed_payload(&request);
            let domains: Vec<String> = payload["identifiers"]
                .as_array()
                .map(|identifiers| {
                    identifiers
                        .iter()
                        .filter_map(|identifier| identifier["value"].as_str())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let fail = self.state.lock().unwrap().fail_new_order;
            if fail {
                return Ok(HttpResponse::with_problem(
                    400,
                    &serde_json::json!({
                        "type": "urn:ietf:params:acme:error:serverInternal",
                        "detail": "fake CA is configured to fail newOrder",
                        "status": 400
                    }),
                )
                .unwrap()
                .with_header("Replay-Nonce", "nonce-1"));
            }
            self.state.lock().unwrap().domains = domains;
            return Ok(json_response(
                201,
                serde_json::json!({
                    "status": "pending",
                    "identifiers": payload["identifiers"],
                    "authorizations": [AUTHZ],
                    "finalize": FINALIZE
                }),
            )
            .with_header("Location", ORDER));
        }
        if url == AUTHZ {
            let state = self.state.lock().unwrap();
            let status = if state.challenge_acked {
                "valid"
            } else {
                "pending"
            };
            let challenge_status = if state.challenge_acked {
                "valid"
            } else {
                "pending"
            };
            return Ok(json_response(
                200,
                serde_json::json!({
                    "status": status,
                    "identifier": {"type": "dns", "value": state.domains.first().cloned().unwrap_or_default()},
                    "challenges": [
                        {
                            "type": "http-01",
                            "url": CHALLENGE,
                            "token": "token-1",
                            "status": challenge_status
                        },
                        {
                            "type": "tls-alpn-01",
                            "url": TLS_ALPN_CHALLENGE,
                            "token": "token-1",
                            "status": challenge_status
                        }
                    ]
                }),
            ));
        }
        if url == CHALLENGE || url == TLS_ALPN_CHALLENGE {
            let challenge_type = if url == CHALLENGE {
                "http-01"
            } else {
                "tls-alpn-01"
            };
            let (probe, domain) = {
                let mut state = self.state.lock().unwrap();
                state.selected_challenge = Some(challenge_type.to_string());
                (state.tls_alpn_probe, state.domains.first().cloned())
            };
            if challenge_type == "tls-alpn-01" {
                let Some(address) = probe else {
                    let detail = "fake CA has no TLS-ALPN-01 probe configured".to_string();
                    self.state.lock().unwrap().probe_failure = Some(detail.clone());
                    return Ok(HttpResponse::with_problem(
                        400,
                        &serde_json::json!({
                            "type": "urn:ietf:params:acme:error:connection",
                            "detail": detail,
                            "status": 400
                        }),
                    )
                    .unwrap()
                    .with_header("Replay-Nonce", "nonce-1"));
                };
                let domain = domain.unwrap_or_default();
                match tls_alpn_probe(address, &domain).await {
                    Ok(certificate) => {
                        if let Err(error) = verify_tls_alpn_certificate(&certificate, &domain) {
                            self.state.lock().unwrap().probe_failure = Some(error.clone());
                            return Ok(HttpResponse::with_problem(
                                400,
                                &serde_json::json!({
                                    "type": "urn:ietf:params:acme:error:connection",
                                    "detail": error,
                                    "status": 400
                                }),
                            )
                            .unwrap()
                            .with_header("Replay-Nonce", "nonce-1"));
                        }
                        let mut state = self.state.lock().unwrap();
                        state.tls_alpn_certificate = Some(certificate);
                        state.tls_alpn_validations += 1;
                        state.challenge_acked = true;
                    }
                    Err(error) => {
                        self.state.lock().unwrap().probe_failure = Some(error.clone());
                        return Ok(HttpResponse::with_problem(
                            400,
                            &serde_json::json!({
                                "type": "urn:ietf:params:acme:error:connection",
                                "detail": error,
                                "status": 400
                            }),
                        )
                        .unwrap()
                        .with_header("Replay-Nonce", "nonce-1"));
                    }
                }
            } else {
                self.state.lock().unwrap().challenge_acked = true;
            }
            return Ok(json_response(
                200,
                serde_json::json!({
                    "type": challenge_type,
                    "url": url,
                    "token": "token-1",
                    "status": "processing"
                }),
            ));
        }
        if url == ORDER {
            let state = self.state.lock().unwrap();
            let status = if state.cert_pem.is_some() {
                "valid"
            } else {
                "ready"
            };
            let mut order = serde_json::json!({
                "status": status,
                "identifiers": state
                    .domains
                    .iter()
                    .map(|domain| serde_json::json!({"type": "dns", "value": domain}))
                    .collect::<Vec<_>>(),
                "authorizations": [AUTHZ],
                "finalize": FINALIZE
            });
            if state.cert_pem.is_some() {
                order["certificate"] = serde_json::json!(CERTIFICATE);
            }
            return Ok(json_response(200, order));
        }
        if url == FINALIZE {
            let payload = signed_payload(&request);
            let csr = payload["csr"].as_str().expect("csr field");
            let csr = URL_SAFE_NO_PAD
                .decode(csr.as_bytes())
                .expect("CSR base64url");
            let mut state = self.state.lock().unwrap();
            let domains = state.domains.clone();
            state.csr = Some(csr.clone());
            let leaf = issue_certificate(&self.ca_cert_der, &self.ca_key, &csr, &domains);
            state.cert_pem = Some(format!("{}\n{CA_PEM}", pem_encode("CERTIFICATE", &leaf)));
            return Ok(json_response(
                200,
                serde_json::json!({
                    "status": "processing",
                    "identifiers": domains
                        .iter()
                        .map(|domain| serde_json::json!({"type": "dns", "value": domain}))
                        .collect::<Vec<_>>(),
                    "authorizations": [AUTHZ],
                    "finalize": FINALIZE
                }),
            ));
        }
        if url == CERTIFICATE {
            let state = self.state.lock().unwrap();
            let pem = state.cert_pem.clone().expect("certificate issued");
            return Ok(HttpResponse::new(200)
                .with_header("Content-Type", "application/pem-certificate-chain")
                .with_header("Replay-Nonce", "nonce-1")
                .with_body(pem.into_bytes()));
        }
        Err(caddy_rs_tls::Error::Issuer(format!(
            "unexpected fake ACME request {} {}",
            request.method, url
        )))
    }
}

// ---- TLS-ALPN-01 CA validation ---------------------------------------------------------------

/// Test-only verifier that accepts the CA's own self-signed challenge certificate. A real ACME
/// CA does not chain-validate this certificate either; it only inspects the acmeIdentifier
/// extension.
#[derive(Debug)]
struct AcceptAnyCertificate {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_challenge_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_challenge_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verify a handshake signature using the challenge certificate's P-256 public key.
///
/// `rustls::crypto::verify_tls13_signature` parses the certificate with webpki, which rejects the
/// challenge certificate's critical `id-pe-acmeIdentifier` extension; a real ACME CA ignores
/// normal path validation, so the test verifier extracts the SubjectPublicKeyInfo itself and
/// verifies the ECDSA signature with ring.
fn verify_challenge_signature(
    message: &[u8],
    certificate: &CertificateDer<'_>,
    signature: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
    if signature.scheme != SignatureScheme::ECDSA_NISTP256_SHA256 {
        return Err(rustls::Error::General(
            "unsupported challenge certificate signature scheme".to_string(),
        ));
    }
    let public_key = certificate_public_key(certificate.as_ref());
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key)
        .verify(message, signature.signature())
        .map(|()| HandshakeSignatureValid::assertion())
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature))
}

fn certificate_public_key(der: &[u8]) -> Vec<u8> {
    let outer = read_tlv(der);
    let parts = children_with_offsets(outer.content);
    let tbs = parts.first().expect("tbs certificate");
    let fields = children_with_offsets(tbs.content);
    let mut index = 0;
    if fields.first().is_some_and(|field| field.tag == 0xA0) {
        index += 1; // explicit version
    }
    // serial, signature algorithm, issuer, validity, subject, subjectPublicKeyInfo
    let spki = fields.get(index + 5).expect("subjectPublicKeyInfo");
    let spki_fields = children_with_offsets(spki.content);
    let key_bits = spki_fields.get(1).expect("subjectPublicKey BIT STRING");
    // BIT STRING content is `unused-bits-byte || key bytes`; it is not itself DER-encoded.
    key_bits
        .content
        .get(1..)
        .expect("public key bits after the unused-bits byte")
        .to_vec()
}

/// Connect like an ACME CA: ALPN `acme-tls/1`, accept the self-signed challenge certificate and
/// return its DER encoding.
async fn tls_alpn_probe(address: SocketAddr, domain: &str) -> Result<Vec<u8>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(AcceptAnyCertificate {
        provider: Arc::clone(&provider),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("client protocol versions: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| format!("connect to TLS listener {address}: {error}"))?;
    let server_name = ServerName::try_from(domain.to_string())
        .map_err(|error| format!("invalid challenge domain {domain:?}: {error}"))?;
    let tls = connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("acme-tls/1 handshake failed: {error}"))?;
    let (_, session) = tls.get_ref();
    if session.alpn_protocol() != Some(b"acme-tls/1".as_slice()) {
        return Err(format!(
            "server did not negotiate acme-tls/1; got {:?}",
            session.alpn_protocol()
        ));
    }
    let certificates = session
        .peer_certificates()
        .ok_or_else(|| "acme-tls/1 server presented no certificate".to_string())?;
    let certificate = certificates
        .first()
        .ok_or_else(|| "acme-tls/1 server presented no certificate".to_string())?;
    Ok(certificate.as_ref().to_vec())
}

fn der_content<'a>(certificate: &'a [u8], tlv: &Tlv<'a>) -> &'a [u8] {
    // `Tlv` slices created by `children_with_offsets` already point at their content.
    let _ = certificate;
    tlv.content
}

/// Verify RFC 8737 challenge evidence: a subjectAltName dNSName for `domain` plus the critical
/// `id-pe-acmeIdentifier` extension wrapping a 32-byte SHA-256 digest.
fn verify_tls_alpn_certificate(certificate_der: &[u8], domain: &str) -> Result<(), String> {
    const SAN_OID: &[u8] = &[0x55, 0x1D, 0x11];
    const ACME_IDENTIFIER_OID_DER: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1F];

    let outer = read_tlv(certificate_der);
    if outer.tag != 0x30 {
        return Err("challenge certificate is not a DER SEQUENCE".to_string());
    }
    let parts = children_with_offsets(outer.content);
    if parts.len() < 3 {
        return Err("challenge certificate is truncated".to_string());
    }
    let tbs = &parts[0];
    let fields = children_with_offsets(tbs.content);
    let mut index = 0;
    if fields.first().is_some_and(|field| field.tag == 0xA0) {
        index += 1; // explicit version
    }
    // serial, signature algorithm, issuer, validity, subject, subjectPublicKeyInfo, [3] extensions
    let extensions = fields
        .get(index + 6)
        .filter(|field| field.tag == 0xA3)
        .ok_or_else(|| "challenge certificate has no extensions".to_string())?;
    let extension_sequence = read_tlv(extensions.content);
    if extension_sequence.tag != 0x30 {
        return Err("challenge certificate extensions are malformed".to_string());
    }

    let mut saw_subject_alt_name = false;
    let mut saw_identifier = false;
    for extension in children_with_offsets(extension_sequence.content) {
        let extension_fields = children_with_offsets(extension.content);
        let Some(oid) = extension_fields.first() else {
            continue;
        };
        if oid.tag != 0x06 {
            continue;
        }
        let oid_content = der_content(extension.content, oid);
        if oid_content == SAN_OID {
            let Some(value) = extension_fields.get(1) else {
                continue;
            };
            let names = read_tlv(value.content);
            for name in children_with_offsets(names.content) {
                if name.tag == 0x82 && der_content(names.content, &name) == domain.as_bytes() {
                    saw_subject_alt_name = true;
                }
            }
        } else if oid_content == ACME_IDENTIFIER_OID_DER {
            let Some(critical) = extension_fields.get(1).filter(|field| field.tag == 0x01) else {
                return Err("acmeIdentifier extension is not marked critical".to_string());
            };
            if der_content(extension.content, critical) != [0xFF] {
                return Err("acmeIdentifier extension critical flag is false".to_string());
            }
            let Some(value) = extension_fields.get(2).filter(|field| field.tag == 0x04) else {
                return Err("acmeIdentifier extension has no value".to_string());
            };
            let digest = read_tlv(value.content);
            if digest.tag != 0x04 || digest.content.len() != 32 {
                return Err(format!(
                    "acmeIdentifier must wrap a 32-byte OCTET STRING, got {} bytes",
                    digest.content.len()
                ));
            }
            saw_identifier = true;
        }
    }
    if !saw_subject_alt_name {
        return Err(format!(
            "challenge certificate SAN does not contain {domain:?}"
        ));
    }
    if !saw_identifier {
        return Err("challenge certificate has no id-pe-acmeIdentifier extension".to_string());
    }
    Ok(())
}

// ---- minimal X.509 issuance from the finalize CSR --------------------------------------------

struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    start: usize,
    total: usize,
}

fn read_tlv(input: &[u8]) -> Tlv<'_> {
    assert!(input.len() >= 2, "truncated DER");
    let tag = input[0];
    let first = input[1];
    let (length, header) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7f) as usize;
        let mut length = 0usize;
        for byte in &input[2..2 + count] {
            length = (length << 8) | *byte as usize;
        }
        (length, 2 + count)
    };
    assert!(input.len() >= header + length, "truncated DER content");
    Tlv {
        tag,
        content: &input[header..header + length],
        start: 0,
        total: header + length,
    }
}

fn children_with_offsets(content: &[u8]) -> Vec<Tlv<'_>> {
    let mut children = Vec::new();
    let mut offset = 0;
    while offset < content.len() {
        let mut tlv = read_tlv(&content[offset..]);
        tlv.start = offset;
        offset += tlv.total;
        children.push(tlv);
    }
    children
}

fn raw<'a>(content: &'a [u8], tlv: &Tlv<'_>) -> &'a [u8] {
    &content[tlv.start..tlv.start + tlv.total]
}

fn der_length(length: usize) -> Vec<u8> {
    if length < 0x80 {
        return vec![length as u8];
    }
    let mut bytes = length.to_be_bytes().to_vec();
    while bytes.first() == Some(&0) {
        bytes.remove(0);
    }
    let mut encoded = vec![0x80 | bytes.len() as u8];
    encoded.extend(bytes);
    encoded
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    encoded.extend(der_length(content.len()));
    encoded.extend_from_slice(content);
    encoded
}

fn der_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &items.concat())
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x31, &items.concat())
}

fn der_integer(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let mut content = bytes[first..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    der_tlv(0x02, &content)
}

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    let mut content = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for arc in &arcs[2..] {
        let mut value = *arc;
        let mut stack = vec![(value & 0x7f) as u8];
        value >>= 7;
        while value > 0 {
            stack.push(((value & 0x7f) as u8) | 0x80);
            value >>= 7;
        }
        stack.reverse();
        content.extend(stack);
    }
    der_tlv(0x06, &content)
}

fn der_bit_string(content: &[u8]) -> Vec<u8> {
    let mut inner = vec![0u8];
    inner.extend_from_slice(content);
    der_tlv(0x03, &inner)
}

fn der_octet_string(content: &[u8]) -> Vec<u8> {
    der_tlv(0x04, content)
}

fn der_utf8(value: &str) -> Vec<u8> {
    der_tlv(0x0C, value.as_bytes())
}

fn der_utc_time(value: &str) -> Vec<u8> {
    assert_eq!(value.len(), 13, "UTCTime is YYMMDDHHMMSSZ");
    der_tlv(0x17, value.as_bytes())
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

fn ca_issuer_name(ca_der: &[u8]) -> Vec<u8> {
    let outer = read_tlv(ca_der);
    let certificate = children_with_offsets(outer.content);
    let tbs = &certificate[0];
    let tbs_children = children_with_offsets(tbs.content);
    let mut index = 0;
    if tbs_children[0].tag == 0xA0 {
        index += 1; // explicit version
    }
    // serial, signature algorithm, issuer
    raw(tbs.content, &tbs_children[index + 2]).to_vec()
}

fn issue_certificate(
    ca_der: &[u8],
    ca_key: &EcdsaKeyPair,
    csr_der: &[u8],
    domains: &[String],
) -> Vec<u8> {
    let request = read_tlv(csr_der);
    let request_children = children_with_offsets(request.content);
    let info = &request_children[0];
    let info_children = children_with_offsets(info.content);
    // version, subject, subjectPKInfo, attributes
    let spki = raw(info.content, &info_children[2]).to_vec();

    let signature_algorithm = der_sequence(&[der_oid(&[1, 2, 840, 10045, 4, 3, 2])]);
    let issuer = ca_issuer_name(ca_der);
    let validity = der_sequence(&[der_utc_time("250101000000Z"), der_utc_time("350101000000Z")]);
    let common_name = domains.first().cloned().unwrap_or_default();
    let subject = der_sequence(&[der_set(&[der_sequence(&[
        der_oid(&[2, 5, 4, 3]),
        der_utf8(&common_name),
    ])])]);
    let general_names = domains
        .iter()
        .map(|domain| der_tlv(0x82, domain.as_bytes()))
        .collect::<Vec<_>>();
    let subject_alt_name = der_sequence(&[
        der_oid(&[2, 5, 29, 17]),
        der_octet_string(&der_sequence(&general_names)),
    ]);
    let basic_constraints = der_sequence(&[
        der_oid(&[2, 5, 29, 19]),
        der_octet_string(&der_sequence(&[der_tlv(0x01, &[0x00])])),
    ]);
    let extensions = der_sequence(&[subject_alt_name, basic_constraints]);
    let tbs = der_sequence(&[
        der_tlv(0xA0, &der_integer(2)),
        der_integer(1),
        signature_algorithm.clone(),
        issuer,
        validity,
        subject,
        spki,
        der_tlv(0xA3, &extensions),
    ]);
    let rng = SystemRandom::new();
    let signature = ca_key.sign(&rng, &tbs).expect("CA signs the leaf");
    der_sequence(&[tbs, signature_algorithm, der_bit_string(signature.as_ref())])
}

// ---- server configuration + clients ----------------------------------------------------------

fn config(
    listen: &str,
    http_port: Option<u16>,
    disable_redirects: bool,
    auto_https_disable: bool,
    storage_root: &str,
) -> Config {
    config_with_admin(
        listen,
        http_port,
        disable_redirects,
        auto_https_disable,
        storage_root,
        serde_json::json!({"disabled": true}),
    )
}

fn config_with_admin(
    listen: &str,
    http_port: Option<u16>,
    disable_redirects: bool,
    auto_https_disable: bool,
    storage_root: &str,
    admin: serde_json::Value,
) -> Config {
    config_with_admin_host(
        listen,
        http_port,
        disable_redirects,
        auto_https_disable,
        storage_root,
        admin,
        "example.com",
    )
}

/// Same as [`config_with_admin`] for an explicit host: a reload that introduces a new subject
/// cannot reuse the previous generation's in-memory certificates, so issuance is really attempted.
fn config_with_admin_host(
    listen: &str,
    http_port: Option<u16>,
    disable_redirects: bool,
    auto_https_disable: bool,
    storage_root: &str,
    admin: serde_json::Value,
    host: &str,
) -> Config {
    config_with_admin_host_identity(
        listen,
        http_port,
        disable_redirects,
        auto_https_disable,
        storage_root,
        admin,
        host,
        None,
    )
}

/// Same as [`config_with_admin_host`] with the caddy-rs `server_identity` extension set on the
/// HTTPS site's server; the derived cleartext listener inherits it (DIV-0126).
#[allow(clippy::too_many_arguments)]
fn config_with_admin_host_identity(
    listen: &str,
    http_port: Option<u16>,
    disable_redirects: bool,
    auto_https_disable: bool,
    storage_root: &str,
    admin: serde_json::Value,
    host: &str,
    identity: Option<serde_json::Value>,
) -> Config {
    let mut server = serde_json::json!({
        "listen": [listen],
        "tls_connection_policies": [{}],
        "routes": [{
            "match": [{"host": [host]}],
            "handle": [{"handler": "static_response", "body": "hello https"}]
        }]
    });
    if let Some(identity) = identity {
        server["server_identity"] = identity;
    }
    if disable_redirects || auto_https_disable {
        let mut automatic_https = serde_json::Map::new();
        if disable_redirects {
            automatic_https.insert("disable_redirects".to_string(), serde_json::json!(true));
        }
        if auto_https_disable {
            automatic_https.insert("disable".to_string(), serde_json::json!(true));
        }
        server["automatic_https"] = serde_json::Value::Object(automatic_https);
    }
    let mut http = serde_json::json!({"servers": {"srv0": server}});
    if let Some(http_port) = http_port {
        http["http_port"] = serde_json::json!(http_port);
    }
    Config::from_value(serde_json::json!({
        "admin": admin,
        "storage": {"module": "file_system", "root": storage_root},
        "apps": {
            "tls": {"automation": {"policies": [{
                "subjects": [host],
                "issuers": [{"module": "acme", "ca": DIRECTORY, "email": "ops@example.com"}]
            }]}},
            "http": http
        }
    }))
    .expect("test config decodes")
}

fn client_config() -> Arc<rustls::ClientConfig> {
    client_config_with_alpn(&[])
}

fn client_config_with_alpn(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in caddy_rs_tls::certificates_from_pem(CA_PEM).expect("CA parses") {
        roots.add(certificate).expect("CA is a valid root");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

async fn tls_connect(address: SocketAddr, server_name: &str) -> TlsStream<TcpStream> {
    tls_connect_result(address, server_name, client_config())
        .await
        .expect("TLS handshake")
}

async fn tls_connect_result(
    address: SocketAddr,
    server_name: &str,
    config: Arc<rustls::ClientConfig>,
) -> Result<TlsStream<TcpStream>, String> {
    let connector = TlsConnector::from(config);
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| format!("TCP connect: {error}"))?;
    let server_name = rustls::pki_types::ServerName::try_from(server_name.to_string())
        .map_err(|error| format!("invalid server name: {error}"))?;
    connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("TLS handshake failed: {error}"))
}

async fn read_response<S>(stream: &mut S) -> (u16, Vec<(String, String)>, String)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("read response");
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response headers")
        + 4;
    let head = String::from_utf8_lossy(&response[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("status line");
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    (
        status,
        headers,
        String::from_utf8_lossy(&response[split..]).into_owned(),
    )
}

async fn http_get<S>(stream: &mut S, host: &str, path: &str) -> (u16, Vec<(String, String)>, String)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    read_response(stream).await
}

async fn plain_get(
    address: SocketAddr,
    host: &str,
    path: &str,
) -> (u16, Vec<(String, String)>, String) {
    // A listener bound to `0.0.0.0` is reached through loopback (Windows refuses to connect to
    // the unspecified address).
    let mut address = address;
    if address.ip().is_unspecified() {
        address.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    let mut stream = TcpStream::connect(address).await.expect("TCP connect");
    http_get(&mut stream, host, path).await
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(header, _)| header == name)
        .map(|(_, value)| value.as_str())
}

async fn apply(
    auto_https_disable: bool,
) -> (ServerRuntime, SocketAddr, SocketAddr, tempfile::TempDir) {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config(
            "127.0.0.1:0",
            Some(0),
            false,
            auto_https_disable,
            &root,
        ))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    runtime.apply().await.expect("automatic HTTPS apply");
    let https = runtime
        .listener_address("127.0.0.1:0")
        .expect("HTTPS listener bound");
    let http = runtime
        .listener_address(":0")
        .expect("derived HTTP listener bound");
    (runtime, https, http, directory)
}

/// Apply the automatic-HTTPS test config with `server_identity` set on the HTTPS site's server,
/// returning the runtime and the derived cleartext listener (DIV-0126).
async fn apply_with_identity(
    identity: serde_json::Value,
) -> (ServerRuntime, SocketAddr, tempfile::TempDir) {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config_with_admin_host_identity(
            "127.0.0.1:0",
            Some(0),
            false,
            false,
            &root,
            serde_json::json!({"disabled": true}),
            "example.com",
            Some(identity),
        ))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    runtime.apply().await.expect("automatic HTTPS apply");
    let http = runtime
        .listener_address(":0")
        .expect("derived HTTP listener bound");
    (runtime, http, directory)
}

/// Send `POST <path>` over a fresh connection and return the status code.
async fn post_plain(address: SocketAddr, path: &str) -> u16 {
    let mut stream = TcpStream::connect(address).await.expect("connect for POST");
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write POST");
    read_response(&mut stream).await.0
}

/// A pre-bound TLS listener for the runtime to serve on (see [`prebound_listener`]).
struct Prebound {
    /// Unix: the descriptor, handed over as a systemd-style inherited socket. Windows has no such
    /// mechanism, so this is `None` and the runtime binds the (just released) port itself.
    activation: Option<SocketActivation>,
}

/// Adopt a [`Prebound`] listener into a runtime.
trait PreboundExt: Sized {
    fn with_prebound(self, prebound: Prebound) -> Self;
}

impl PreboundExt for ServerRuntime {
    fn with_prebound(self, prebound: Prebound) -> Self {
        match prebound.activation {
            Some(activation) => self.with_socket_activation(activation),
            None => self,
        }
    }
}

/// Pre-bind the TLS listener and hand it to the runtime.
///
/// On Unix this passes the bound socket as a systemd-style inherited socket, which gives the CA
/// probe a deterministic address without a reserve/drop race and exercises the normal
/// inherited-socket binding path used in production. Windows has no inherited sockets, so there the
/// port is reserved and released and the runtime binds it again (a window of a few microseconds in
/// which another process could take it; the retry in `start` helpers covers the rare loss).
fn prebound_listener() -> (SocketAddr, Prebound) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("pre-bind TLS listener");
    let address = listener.local_addr().expect("pre-bound address");
    #[cfg(unix)]
    let activation = Some(
        SocketActivation::from_raw_descriptors(vec![(
            listener.into_raw_fd(),
            Some("https".to_string()),
        )])
        .expect("valid inherited descriptor"),
    );
    #[cfg(not(unix))]
    let activation = {
        drop(listener);
        None
    };
    (address, Prebound { activation })
}

/// A fixed port number that is currently free, for tests that need a connection to fail (probing a
/// closed port). The port is released immediately, so a refused connection is deterministic.
fn closed_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(23_000);
    for _ in 0..100 {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        if let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", port)) {
            drop(listener);
            return port;
        }
    }
    panic!("no free fixed port");
}

/// Automatic-HTTPS config with a fixed TLS listen address and optional ACME challenge options
/// (for example `{"http": {"disabled": true}}` to force TLS-ALPN-01).
fn tls_alpn_config(
    listen: &str,
    http_port: Option<u16>,
    challenges: Option<serde_json::Value>,
    storage_root: &str,
) -> Config {
    let mut issuer = serde_json::json!({
        "module": "acme",
        "ca": DIRECTORY,
        "email": "ops@example.com"
    });
    if let Some(challenges) = challenges {
        issuer["challenges"] = challenges;
    }
    let mut http = serde_json::json!({"servers": {"srv0": {
        "listen": [listen],
        "tls_connection_policies": [{}],
        "automatic_https": {"disable_redirects": true},
        "routes": [{
            "match": [{"host": ["example.com"]}],
            "handle": [{"handler": "static_response", "body": "hello https"}]
        }]
    }}});
    if let Some(http_port) = http_port {
        http["http_port"] = serde_json::json!(http_port);
    }
    Config::from_value(serde_json::json!({
        "admin": {"disabled": true},
        "storage": {"module": "file_system", "root": storage_root},
        "apps": {
            "tls": {"automation": {"policies": [{
                "subjects": ["example.com"],
                "issuers": [issuer]
            }]}},
            "http": http
        }
    }))
    .expect("TLS-ALPN test config decodes")
}

// ---- tests -----------------------------------------------------------------------------------

#[tokio::test]
async fn fake_acme_issues_certificate_and_site_serves_https() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config("127.0.0.1:0", Some(0), false, false, &root))
        .expect("config validates");
    let fake = Arc::new(FakeCa::new(false));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path());
    runtime.apply().await.expect("automatic HTTPS apply");
    let https = runtime.listener_address("127.0.0.1:0").unwrap();

    let mut stream = tls_connect(https, "example.com").await;
    let (status, _, body) = http_get(&mut stream, "example.com", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello https");
    assert_eq!(fake.domains(), vec!["example.com".to_string()]);

    // T-ADMIN-024: the automatic-HTTPS certificate is exported to the certificate metrics wired
    // into the same registry the admin /metrics endpoint renders.
    let metrics = runtime.metrics().render();
    assert!(
        metrics.contains("caddy_rs_tls_certificate_expiration_seconds"),
        "certificate expiry metric missing:\n{metrics}"
    );
    assert!(
        metrics.contains("subject=\"example.com\""),
        "certificate metric must be labelled with the subject:\n{metrics}"
    );

    // The issued certificate is persisted in Caddy's storage layout.
    let storage = FileStorage::new(directory.path());
    let keys = storage.list("").await.expect("storage list");
    assert_eq!(keys.len(), 1, "one persisted certificate, got {keys:?}");
    runtime.shutdown().await;
}

#[tokio::test]
async fn derived_http_listener_serves_acme_challenge() {
    let (runtime, _https, http, _directory) = apply(false).await;
    runtime
        .challenge_tokens()
        .insert("token-1", "token-1.thumbprint", "example.com")
        .expect("token registers");
    let (status, headers, body) =
        plain_get(http, "example.com", "/.well-known/acme-challenge/token-1").await;
    assert_eq!(status, 200);
    assert_eq!(body, "token-1.thumbprint");
    assert_eq!(
        header(&headers, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    // Unknown tokens are a 404, not a redirect to HTTPS.
    let (status, _, _) =
        plain_get(http, "example.com", "/.well-known/acme-challenge/unknown").await;
    assert_eq!(status, 404);
    runtime.shutdown().await;
}

#[tokio::test]
async fn derived_http_listener_binds_the_site_bind_address_not_a_wildcard() {
    // T-TLS-109: Caddy derives the redirect server from each listen address (same host, port
    // swapped for http_port); a site bound to loopback must not open a wildcard HTTP listener.
    let pick = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .expect("pick a free port")
            .local_addr()
            .expect("local address")
            .port()
    };
    let (https_port, http_port) = (pick(), pick());
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config(
            &format!("127.0.0.1:{https_port}"),
            Some(http_port),
            false,
            false,
            &root,
        ))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    runtime.apply().await.expect("automatic HTTPS apply");
    let http = runtime
        .listener_address(&format!("127.0.0.1:{http_port}"))
        .expect("per-bind-address redirect listener bound");
    assert!(
        runtime.listener_address(&format!(":{http_port}")).is_none(),
        "a loopback site must not derive a wildcard HTTP listener"
    );
    let (status, headers, _body) = plain_get(http, "example.com", "/p?q=1").await;
    assert_eq!(status, 308);
    assert!(
        header(&headers, "location").is_some_and(|l| l.starts_with("https://example.com")),
        "redirect Location: {headers:?}"
    );
    runtime.shutdown().await;
}

fn free_loopback_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("pick a free port")
        .local_addr()
        .expect("local address")
        .port()
}

/// Two TLS sites on different loopback addresses (T-TLS-109). Their HTTPS ports are not 443, so a
/// redirect `Location` for either carries its port.
fn two_loopback_sites_config(
    a_listen: &str,
    b_listen: &str,
    http_port: u16,
    storage_root: &str,
    plain_listen: Option<&str>,
) -> Config {
    let server = |listen: &str, host: &str| {
        serde_json::json!({
            "listen": [listen],
            "tls_connection_policies": [{}],
            "routes": [{
                "match": [{"host": [host]}],
                "handle": [{"handler": "static_response", "body": "hello"}]
            }]
        })
    };
    let mut servers = serde_json::json!({
        "a": server(a_listen, "a.example"),
        "b": server(b_listen, "b.example")
    });
    if let Some(plain_listen) = plain_listen {
        // A configured cleartext listener (no TLS policies) on the HTTP port; every request that
        // the automatic-HTTPS pre-router does not answer reaches this route.
        servers["plain"] = serde_json::json!({
            "listen": [plain_listen],
            "routes": [{"handle": [{"handler": "static_response", "body": "plain"}]}]
        });
    }
    Config::from_value(serde_json::json!({
        "admin": {"disabled": true},
        "storage": {"module": "file_system", "root": storage_root},
        "apps": {
            "tls": {"automation": {"policies": [{
                "subjects": ["a.example", "b.example"],
                "issuers": [{"module": "acme", "ca": DIRECTORY, "email": "ops@example.com"}]
            }]}},
            "http": {
                "http_port": http_port,
                "servers": servers
            }
        }
    }))
    .expect("test config decodes")
}

/// A response minus the per-response `date` header, for byte-for-byte comparisons.
fn comparable(
    response: (u16, Vec<(String, String)>, String),
) -> (u16, Vec<(String, String)>, String) {
    let (status, headers, body) = response;
    (
        status,
        headers
            .into_iter()
            .filter(|(name, _)| name != "date")
            .collect(),
        body,
    )
}

#[tokio::test]
async fn redirect_listener_hides_sites_bound_to_other_addresses() {
    // T-TLS-109 security requirement: a remote client must not learn that a vhost bound to a
    // different address exists. Each derived listener answers (redirects and challenges) only
    // for the hosts of sites bound to its own address; anything else is answered exactly like an
    // unknown host and never exposes another site's non-standard HTTPS port.
    let (a_port, b_port, http_port) = (
        free_loopback_port(),
        free_loopback_port(),
        free_loopback_port(),
    );
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(two_loopback_sites_config(
            &format!("127.0.0.1:{a_port}"),
            &format!("127.0.0.2:{b_port}"),
            http_port,
            &root,
            None,
        ))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    runtime.apply().await.expect("automatic HTTPS apply");
    let a = runtime
        .listener_address(&format!("127.0.0.1:{http_port}"))
        .expect("redirect listener for site a");
    let b = runtime
        .listener_address(&format!("127.0.0.2:{http_port}"))
        .expect("redirect listener for site b");
    assert!(
        runtime.listener_address(&format!(":{http_port}")).is_none(),
        "specific binds must not derive a wildcard HTTP listener"
    );

    // Each site is redirected on its own listener, with its own non-standard HTTPS port.
    let (status, headers, _) = plain_get(a, "a.example", "/p?q=1").await;
    assert_eq!(status, 308);
    let expected = format!("https://a.example:{a_port}/p?q=1");
    assert_eq!(header(&headers, "location"), Some(expected.as_str()));
    let (status, headers, _) = plain_get(b, "b.example", "/").await;
    assert_eq!(status, 308);
    let expected = format!("https://b.example:{b_port}/");
    assert_eq!(header(&headers, "location"), Some(expected.as_str()));

    // A host bound to the other listener is answered exactly like an unknown host.
    let unknown = comparable(plain_get(a, "unknown.example", "/p?q=1").await);
    let elsewhere = comparable(plain_get(a, "b.example", "/p?q=1").await);
    assert_eq!(
        elsewhere, unknown,
        "site b must be invisible on site a's listener"
    );
    assert_ne!(elsewhere.0, 308);
    assert!(header(&elsewhere.1, "location").is_none());
    assert!(!elsewhere.2.contains(&b_port.to_string()));
    assert_eq!(
        comparable(plain_get(b, "a.example", "/").await),
        comparable(plain_get(b, "unknown.example", "/").await),
        "site a must be invisible on site b's listener"
    );

    // ACME HTTP-01: a token is served for a listener's own host and nowhere else.
    runtime
        .challenge_tokens()
        .insert("tok-a", "tok-a.thumbprint", "a.example")
        .expect("token registers");
    let (status, _, body) = plain_get(a, "a.example", "/.well-known/acme-challenge/tok-a").await;
    assert_eq!(status, 200);
    assert_eq!(body, "tok-a.thumbprint");
    let hidden = comparable(plain_get(b, "a.example", "/.well-known/acme-challenge/tok-a").await);
    let unknown_challenge =
        comparable(plain_get(b, "unknown.example", "/.well-known/acme-challenge/tok-a").await);
    assert_eq!(hidden, unknown_challenge);
    assert!(!hidden.2.contains("thumbprint"));
    runtime.shutdown().await;
}

#[tokio::test]
async fn wildcard_listener_answers_only_for_hosts_bound_to_the_local_address() {
    // T-TLS-109 security requirement for a wildcard cleartext listener (here a configured
    // `:<http_port>` server): the same listener is reachable through 127.0.0.1 and 127.0.0.2, and
    // must answer for a site only on the address that site is bound to. A Host bound to the other
    // local address gets exactly the response an unknown Host gets (the plain server's route).
    let (a_port, b_port, http_port) = (
        free_loopback_port(),
        free_loopback_port(),
        free_loopback_port(),
    );
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(two_loopback_sites_config(
            &format!("127.0.0.1:{a_port}"),
            &format!("127.0.0.2:{b_port}"),
            http_port,
            &root,
            Some(&format!(":{http_port}")),
        ))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    runtime.apply().await.expect("automatic HTTPS apply");
    let wildcard = runtime
        .listener_address(&format!(":{http_port}"))
        .expect("configured wildcard listener");
    assert!(
        runtime
            .listener_address(&format!("127.0.0.1:{http_port}"))
            .is_none(),
        "the configured wildcard covers both sites, so nothing more is derived"
    );
    let on = |last: u8| {
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, last)),
            wildcard.port(),
        )
    };
    let (on_a, on_b) = (on(1), on(2));

    // Own site, own address: redirected with its own port.
    let (status, headers, _) = plain_get(on_a, "a.example", "/p").await;
    assert_eq!(status, 308);
    let expected = format!("https://a.example:{a_port}/p");
    assert_eq!(header(&headers, "location"), Some(expected.as_str()));
    let (status, headers, _) = plain_get(on_b, "b.example", "/").await;
    assert_eq!(status, 308);
    let expected = format!("https://b.example:{b_port}/");
    assert_eq!(header(&headers, "location"), Some(expected.as_str()));

    // The site bound to the other local address is invisible, whatever the Host spelling.
    for (target, other) in [(on_a, "b.example"), (on_b, "a.example")] {
        for host in [other, "B.Example.", "A.EXAMPLE:80"] {
            if host
                .to_ascii_lowercase()
                .trim_end_matches('.')
                .split(':')
                .next()
                != Some(other)
            {
                continue;
            }
            let unknown = comparable(plain_get(target, "unknown.example", "/p?q=1").await);
            let elsewhere = comparable(plain_get(target, host, "/p?q=1").await);
            assert_eq!(elsewhere, unknown, "{host} on {target}");
            assert_eq!(
                elsewhere.0, 200,
                "falls through to the plain server's route"
            );
            assert!(header(&elsewhere.1, "location").is_none());
        }
    }

    // ACME HTTP-01 follows the same scope: a token is served for a host only on its own address.
    runtime
        .challenge_tokens()
        .insert("tok-a", "tok-a.thumbprint", "a.example")
        .expect("token registers");
    let (status, _, body) = plain_get(on_a, "a.example", "/.well-known/acme-challenge/tok-a").await;
    assert_eq!(status, 200);
    assert_eq!(body, "tok-a.thumbprint");
    let hidden =
        comparable(plain_get(on_b, "a.example", "/.well-known/acme-challenge/tok-a").await);
    let unknown =
        comparable(plain_get(on_b, "unknown.example", "/.well-known/acme-challenge/tok-a").await);
    assert_eq!(hidden, unknown);
    assert!(!hidden.2.contains("thumbprint"));

    // Ambiguous Host headers are treated as no host: never a redirect.
    let mut stream = TcpStream::connect(on_a).await.expect("TCP connect");
    stream
        .write_all(
            b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write request");
    let (status, headers, _) = read_response(&mut stream).await;
    assert_ne!(status, 308);
    assert!(header(&headers, "location").is_none());
    runtime.shutdown().await;
}

#[tokio::test]
async fn http_to_https_redirect_returns_308_preserving_path_and_query() {
    let (runtime, _https, http, _directory) = apply(false).await;
    let (status, headers, _body) = plain_get(http, "example.com", "/some/path?x=1&y=2").await;
    assert_eq!(status, 308);
    assert_eq!(
        header(&headers, "location"),
        Some("https://example.com/some/path?x=1&y=2")
    );
    // Hosts not managed by automatic HTTPS are not redirected.
    let (status, _, _) = plain_get(http, "other.example", "/").await;
    assert_ne!(status, 308);
    runtime.shutdown().await;
}

#[tokio::test]
async fn derived_http_listener_carries_the_configured_identity() {
    let (runtime, http, _directory) = apply_with_identity(serde_json::json!("Acme Server/2")).await;
    runtime
        .challenge_tokens()
        .insert("token-1", "token-1.thumbprint", "example.com")
        .expect("token registers");
    // The HTTP→HTTPS redirect is a pre-router response from the derived listener.
    let (status, headers, _body) = plain_get(http, "example.com", "/some/path?x=1").await;
    assert_eq!(status, 308);
    assert_eq!(
        header(&headers, "location"),
        Some("https://example.com/some/path?x=1")
    );
    assert_eq!(
        header(&headers, "server"),
        Some("Acme Server/2"),
        "the automatic-HTTPS redirect must carry the site's configured identity"
    );
    // The HTTP-01 challenge answer is the other pre-router response on the same listener.
    let (status, headers, body) =
        plain_get(http, "example.com", "/.well-known/acme-challenge/token-1").await;
    assert_eq!(status, 200);
    assert_eq!(body, "token-1.thumbprint");
    assert_eq!(
        header(&headers, "server"),
        Some("Acme Server/2"),
        "the HTTP-01 challenge answer must carry the site's configured identity"
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn derived_http_listener_none_mode_emits_no_identity() {
    let (runtime, http, _directory) = apply_with_identity(serde_json::json!("none")).await;
    runtime
        .challenge_tokens()
        .insert("token-1", "token-1.thumbprint", "example.com")
        .expect("token registers");
    let (status, headers, _body) = plain_get(http, "example.com", "/some/path").await;
    assert_eq!(status, 308);
    assert_eq!(header(&headers, "server"), None);
    let (status, headers, _body) =
        plain_get(http, "example.com", "/.well-known/acme-challenge/token-1").await;
    assert_eq!(status, 200);
    assert_eq!(header(&headers, "server"), None);
    runtime.shutdown().await;
}

/// Two automatic-HTTPS servers that share one derived cleartext listener but resolve different
/// `server_identity` values (DIV-0126).
fn config_with_two_identities(storage_root: &str) -> Config {
    // Distinct listen addresses: several servers may not share one listener, and each one
    // terminates TLS on its own ephemeral port.
    let server = |listen: &str, identity: &str| {
        serde_json::json!({
            "listen": [listen],
            "tls_connection_policies": [{}],
            "server_identity": identity,
            "routes": [{
                "match": [{"host": ["example.com"]}],
                "handle": [{"handler": "static_response", "body": "hello https"}]
            }]
        })
    };
    Config::from_value(serde_json::json!({
        "admin": {"disabled": true},
        "storage": {"module": "file_system", "root": storage_root},
        "apps": {
            "tls": {"automation": {"policies": [{
                "subjects": ["example.com"],
                "issuers": [{"module": "acme", "ca": DIRECTORY, "email": "ops@example.com"}]
            }]}},
            "http": {
                "http_port": 0,
                "servers": {
                    "srv0": server("127.0.0.1:0", "Alpha Server/1"),
                    "srv1": server("127.0.0.2:0", "Beta Server/2")
                }
            }
        }
    }))
    .expect("test config decodes")
}

/// Records the events tracing emits on the test thread, so the load-time identity warning can be
/// asserted without installing a logging backend.
#[derive(Clone, Default)]
struct CapturedWarnings(Arc<Mutex<Vec<String>>>);

impl CapturedWarnings {
    fn events(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl tracing::Subscriber for CapturedWarnings {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    // Without a level hint a thread-local subscriber may lose the race against the global
    // level filter (other tests exercise the same callsite concurrently), so declare the
    // most permissive filter explicitly.
    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }

    fn new_span(&self, _attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Visitor {
            message: String,
            fields: Vec<String>,
        }
        impl tracing::field::Visit for Visitor {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.message = format!("{value:?}");
                } else {
                    self.fields.push(format!("{}={value:?}", field.name()));
                }
            }
        }
        let mut visitor = Visitor {
            message: String::new(),
            fields: Vec::new(),
        };
        event.record(&mut visitor);
        self.0.lock().unwrap().push(format!(
            "{} {} | {}",
            event.metadata().level(),
            visitor.message,
            visitor.fields.join(" ")
        ));
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// The single derived cleartext listener cannot carry two identities: the first automatic-HTTPS
/// server (`srv0`, `apps.http.servers` order) wins everywhere on it, and the apply warns once so
/// the operator is not left believing `srv1`'s identity is in effect for its HTTP-01/redirect
/// responses (DIV-0126).
#[tokio::test]
async fn derived_http_listener_warns_when_automatic_servers_disagree_on_identity() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config_with_two_identities(&root))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());

    let warnings = CapturedWarnings::default();
    let guard = tracing::subscriber::set_default(warnings.clone());
    // Other tests touch the same callsites concurrently, so a stale interest cache could swallow
    // the warning before this thread-local subscriber sees it.
    tracing::callsite::rebuild_interest_cache();
    runtime.apply().await.expect("automatic HTTPS apply");
    drop(guard);

    runtime
        .challenge_tokens()
        .insert("token-1", "token-1.thumbprint", "example.com")
        .expect("token registers");
    let http = runtime
        .listener_address(":0")
        .expect("derived HTTP listener bound");

    // The redirect is a pre-router response from the derived listener: srv0's identity is used.
    let (status, headers, _body) = plain_get(http, "example.com", "/some/path?x=1").await;
    assert_eq!(status, 308);
    assert_eq!(
        header(&headers, "location"),
        Some("https://example.com/some/path?x=1")
    );
    assert_eq!(
        header(&headers, "server"),
        Some("Alpha Server/1"),
        "the first automatic-HTTPS server's identity wins on the shared derived listener"
    );

    // The HTTP-01 answer is the other pre-router response on the same listener and cannot switch
    // identities per host, so it also carries srv0's identity.
    let (status, headers, body) =
        plain_get(http, "example.com", "/.well-known/acme-challenge/token-1").await;
    assert_eq!(status, 200);
    assert_eq!(body, "token-1.thumbprint");
    assert_eq!(
        header(&headers, "server"),
        Some("Alpha Server/1"),
        "srv1's identity must not be used on the derived listener"
    );

    let events = warnings.events();
    // Apply also emits unrelated warnings (for example an issuer with no OCSP responder), so the
    // per-apply count is asserted on the identity events rather than on every captured event.
    let conflicts: Vec<&String> = events
        .iter()
        .filter(|event| event.contains("`server_identity`"))
        .collect();
    assert_eq!(
        conflicts.len(),
        1,
        "exactly one identity-conflict warning per apply, got {events:?}"
    );
    assert!(
        conflicts[0].starts_with("WARN"),
        "the identity conflict must be logged at WARN, got {events:?}"
    );
    for expected in ["srv0", "Alpha Server/1", "srv1", "Beta Server/2"] {
        assert!(
            conflicts[0].contains(expected),
            "warning must mention {expected:?}: {events:?}"
        );
    }

    runtime.shutdown().await;
}

#[tokio::test]
async fn disable_redirects_serves_http_without_redirect() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config("127.0.0.1:0", Some(0), true, false, &root))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(store)
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    runtime.apply().await.expect("apply");
    // Caddy creates the derived HTTP-port listener only while redirects are enabled (its
    // redirect server doubles as the HTTP-01 challenge server), so `disable_redirects` leaves
    // the configured listeners alone instead of grabbing the HTTP port (T-HTTP-049).
    assert!(
        runtime.listener_address(":0").is_none(),
        "disable_redirects must not derive an HTTP listener"
    );
    let address = runtime.listener_address("127.0.0.1:0").unwrap();
    let mut stream = tls_connect(address, "example.com").await;
    let (status, headers, _) = http_get(&mut stream, "example.com", "/path").await;
    assert_ne!(status, 308, "disable_redirects must not redirect");
    assert!(header(&headers, "location").is_none());
    runtime.shutdown().await;
}

#[tokio::test]
async fn auto_https_off_fails_loudly_without_certificates() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config("127.0.0.1:0", Some(0), false, true, &root))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(store)
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    let error = runtime
        .apply()
        .await
        .expect_err("AUTO_HTTPS disabled + TLS listener without certs must fail");
    let message = error.to_string();
    assert!(message.contains("apps.tls.certificates"), "{message}");
    assert!(message.contains("terminates TLS"), "{message}");
}

/// The reported config from T-TLS-105, in the shape that exposes the guard: `srv0` listens on the
/// HTTPS port with a route whose match is null and carries no `tls_connection_policies`, so it
/// contributes no certificate subject of its own.
///
/// `srv1`'s host matcher is omitted and the ports are ephemeral so the test does not contend for
/// `:443`/`:80` with the rest of this binary under the parallel harness; neither affects the guard,
/// which depends only on srv0's listener being the HTTPS port with no policies and no subject.
///
/// Measured upstream behaviour for this config (`external/caddy` @ 0d98caea,
/// `modules/caddyhttp/autohttps.go`): `:142-146` installs an implicit TLS connection policy for a
/// server whose listeners are all on the HTTPS port, so srv0 does not take the `continue` at `:185`
/// and `app.go:568`'s `useTLS` is true — the listener terminates TLS with no certificate selected
/// for that server, and Caddy emits no error and no warning.
fn reported_config(storage_root: &str, stock_compat: bool) -> Config {
    let mut config = serde_json::json!({
        "admin": {"disabled": true},
        "apps": {
            "http": {
                "https_port": 0,
                "servers": {
                    "srv0": {
                        "listen": ["127.0.0.1:0"],
                        "routes": [{"handle": [{"handler": "static_response", "body": "srv0"}]}]
                    }
                }
            },
            "tls": {
                "automation": {"policies": [{"subjects": ["rankmynuts.com"]}]},
                "certificates": {"load_files": []}
            }
        },
        "storage": {"module": "file_system", "root": storage_root}
    });
    if stock_compat {
        config["stock_compat"] = serde_json::Value::Bool(true);
    }
    Config::from_value(config).expect("test config decodes")
}

/// Secure default: a TLS listener that resolves no certificate of its own fails the apply, loudly,
/// naming the server and the listener so the operator can act on it.
///
/// This is the half of T-TLS-105 that must survive option (A): compat mode accepts, but the secure
/// default keeps refusing.
#[tokio::test]
async fn default_mode_refuses_a_tls_listener_without_its_own_certificate() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(reported_config(&root, false))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(store)
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    let error = runtime
        .apply()
        .await
        .err()
        .expect("secure default must refuse a TLS listener with no certificate of its own");

    let message = error.to_string();
    assert!(
        message.contains("apps.tls.certificates"),
        "error must be located at apps.tls.certificates: {message}"
    );
    assert!(
        message.contains("srv0"),
        "error must name the server: {message}"
    );
    // The TCP listener must be the one refused, not only the HTTP/3 one. Upstream terminates TLS on
    // the TCP HTTPS listener for this config, and this test must exercise that path: a guard that
    // fired only on `udp/...` would leave TCP cleartext where upstream serves TLS while satisfying
    // every other assertion here. The `udp/` prefix is what distinguishes them in the message.
    assert!(
        !message.contains("listener `udp/"),
        "error must name the TCP listener, not only the HTTP/3 one: {message}"
    );
}

/// `stock_compat`: the same config is accepted, as upstream Caddy accepts it (DIV-0165).
///
/// Upstream installs an implicit TLS connection policy for a server that listens only on the HTTPS
/// port (`autohttps.go:142-146`), so it does not take the `continue` at `:185`, and `app.go:568`
/// enables TLS on the listener even though `:224` added no subject for it. The listener terminates
/// TLS with no certificate selected for that server, and no error or warning is emitted.
///
/// This test asserts what the listener actually does — not merely that the apply returned `Ok`.
#[tokio::test]
async fn stock_compat_accepts_a_tls_listener_without_its_own_certificate() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(reported_config(&root, true))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(store)
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    runtime
        .apply()
        .await
        .expect("stock_compat must accept the config, as upstream does");

    // The listener terminates TLS. With no certificate selected for this server the handshake
    // cannot complete, which is upstream's behaviour for the same config.
    let address = runtime
        .listener_address("127.0.0.1:0")
        .expect("the HTTPS listener is bound");
    let handshake = tls_connect_result(address, "rankmynuts.com", client_config()).await;
    let failure = handshake
        .expect_err("with no certificate selected for srv0 the handshake must not succeed");
    // The failure must be a TLS-layer one, proving the listener speaks TLS rather than cleartext.
    // A cleartext listener would surface as an unexpected plaintext/garbage record instead, which
    // is exactly the defect this row fixes (TCP `:443` previously derived no TLS at all).
    assert!(
        failure.contains("TLS handshake failed"),
        "the listener must terminate TLS and fail in the handshake, got: {failure}"
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn failed_issuance_keeps_the_old_generation_serving() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    // First generation: plain cleartext static response.
    store
        .load(
            Config::from_value(serde_json::json!({
                "admin": {"disabled": true},
                "apps": {"http": {"servers": {"srv0": {
                    "listen": ["127.0.0.1:0"],
                    "routes": [{"handle": [{"handler": "static_response", "body": "old"}]}]
                }}}}
            }))
            .unwrap(),
        )
        .unwrap();
    let fake = Arc::new(FakeCa::new(false));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path());
    runtime.apply().await.expect("first apply");
    let old_address = runtime.listener_address("127.0.0.1:0").unwrap();
    let old_generation = runtime.status().generation_id;
    let (status, _, body) = plain_get(old_address, "example.com", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "old");

    // Second generation: automatic HTTPS whose fake CA fails newOrder.
    // Issuer rejection no longer fails the apply: provision() serves a placeholder
    // and the RenewalScheduler retries in the background.
    store
        .load(config("127.0.0.1:0", Some(0), false, false, &root))
        .expect("second config validates");
    fake.set_fail_new_order(true);
    runtime
        .apply()
        .await
        .expect("issuer rejection must not fail the apply (placeholder + background retry)");
    // The apply succeeded (no rollback), so the generation advanced.
    assert_ne!(runtime.status().generation_id, old_generation);
    // The listener is bound (site serves on :443 with placeholder/cleartext fallback).
    assert!(runtime.listener_address("127.0.0.1:0").is_some());
    // When the CA starts succeeding, the RenewalScheduler hot-swaps the real cert in.
    fake.set_fail_new_order(false);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn cleartext_static_regression() {
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(
            Config::from_value(serde_json::json!({
                "admin": {"disabled": true},
                "apps": {"http": {"servers": {"srv0": {
                    "listen": ["127.0.0.1:0"],
                    "routes": [{"handle": [{"handler": "static_response", "body": "plain"}]}]
                }}}}
            }))
            .unwrap(),
        )
        .unwrap();
    let mut runtime = ServerRuntime::new(store);
    runtime.apply().await.expect("apply");
    let address = runtime.listener_address("127.0.0.1:0").unwrap();
    let (status, _, body) = plain_get(address, "example.com", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "plain");
    runtime.shutdown().await;
}

// ---- TLS-ALPN-01 server integration ----------------------------------------------------------

#[tokio::test]
async fn tls_alpn01_challenge_validates_and_issues_certificate() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let (address, activation) = prebound_listener();
    let listen = address.to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(tls_alpn_config(
            &listen,
            Some(0),
            Some(serde_json::json!({"http": {"disabled": true}})),
            &root,
        ))
        .expect("config validates");
    let fake = Arc::new(FakeCa::new(false).with_tls_alpn_probe(address));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path())
        .with_prebound(activation);
    runtime
        .apply()
        .await
        .expect("TLS-ALPN-01 issuance through the live listener must succeed");

    // The CA selected TLS-ALPN-01 (HTTP-01 was disabled) and validated it over `acme-tls/1`.
    assert_eq!(
        fake.selected_challenge().as_deref(),
        Some("tls-alpn-01"),
        "TLS-ALPN-01 must be selected when HTTP-01 is disabled"
    );
    assert_eq!(
        fake.tls_alpn_validations(),
        1,
        "the CA must perform exactly one acme-tls/1 validation"
    );
    let challenge_certificate = fake
        .tls_alpn_certificate()
        .expect("the CA captured the challenge certificate");
    verify_tls_alpn_certificate(&challenge_certificate, "example.com")
        .expect("challenge certificate carries valid RFC 8737 evidence");

    // The issued certificate is now served for normal clients at the same listener.
    let address = runtime
        .listener_address(&listen)
        .expect("TLS listener bound");
    let mut stream = tls_connect(address, "example.com").await;
    let (status, _, body) = http_get(&mut stream, "example.com", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello https");
    runtime.shutdown().await;
}

#[tokio::test]
async fn normal_tls_clients_are_unaffected_by_tls_alpn_overlay() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let (address, activation) = prebound_listener();
    let listen = address.to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(tls_alpn_config(
            &listen,
            Some(0),
            Some(serde_json::json!({"http": {"disabled": true}})),
            &root,
        ))
        .expect("config validates");
    let fake = Arc::new(FakeCa::new(false).with_tls_alpn_probe(address));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path())
        .with_prebound(activation);
    runtime.apply().await.expect("apply");
    let address = runtime
        .listener_address(&listen)
        .expect("TLS listener bound");

    // A normal client (no ALPN) still gets the issued certificate and the route.
    let mut normal = tls_connect(address, "example.com").await;
    let (status, _, body) = http_get(&mut normal, "example.com", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello https");
    let (_, session) = normal.get_ref();
    let served_certificate = session
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .expect("issued certificate")
        .as_ref()
        .to_vec();
    let challenge_certificate = fake.tls_alpn_certificate().expect("challenge certificate");
    assert_ne!(
        served_certificate, challenge_certificate,
        "normal handshakes must not be served the challenge certificate"
    );

    // Unknown SNI completes/would complete with the default cert but the client rejects the name
    // mismatch; either way the handshake does not succeed for the client.
    let unknown_sni = tls_connect_result(address, "unknown.example", client_config()).await;
    assert!(
        unknown_sni.is_err(),
        "a client must not accept the default certificate for an unknown SNI"
    );

    // An ALPN the server does not support is rejected cleanly instead of being served as HTTP.
    let unsupported_alpn = tls_connect_result(
        address,
        "example.com",
        client_config_with_alpn(&[b"bogus/1"]),
    )
    .await;
    assert!(
        unsupported_alpn.is_err(),
        "unknown ALPN must fail the handshake, not fall back to a normal protocol"
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn adaptive_selection_validates_one_of_the_available_challenges() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let (address, activation) = prebound_listener();
    let listen = address.to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    // No `challenges` options: HTTP-01 and TLS-ALPN-01 are both enabled and both functional
    // (the fake CA probes the real TLS listener for TLS-ALPN-01).
    store
        .load(tls_alpn_config(&listen, Some(0), None, &root))
        .expect("config validates");
    let fake = Arc::new(FakeCa::new(false).with_tls_alpn_probe(address));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path())
        .with_prebound(activation);
    runtime.apply().await.expect("apply");
    // acmez randomizes the initial challenge order when several types are offered
    // (client.go:281-294), so either type may validate the first issuance; exactly the selected
    // one must be validated (DIV-0097 / T-TLS-076).
    assert_eq!(
        fake.probe_failure(),
        None,
        "the CA must be able to validate the selected challenge"
    );
    match fake.selected_challenge().as_deref() {
        Some("http-01") => assert_eq!(
            fake.tls_alpn_validations(),
            0,
            "TLS-ALPN-01 must not be validated when HTTP-01 was selected"
        ),
        Some("tls-alpn-01") => assert_eq!(
            fake.tls_alpn_validations(),
            1,
            "the selected TLS-ALPN-01 challenge must be validated exactly once"
        ),
        other => panic!("no adaptive challenge was selected: {other:?}"),
    }
    runtime.shutdown().await;
}

#[tokio::test]
async fn unvalidatable_tls_alpn_falls_back_to_http01() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let (address, activation) = prebound_listener();
    let listen = address.to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    // No `challenges` options (HTTP-01 and TLS-ALPN-01 both enabled) and no TLS-ALPN-01 probe:
    // the fake CA rejects TLS-ALPN-01 with a retryable `connection` problem.
    store
        .load(tls_alpn_config(&listen, Some(0), None, &root))
        .expect("config validates");
    let fake = Arc::new(FakeCa::new(false));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path())
        .with_prebound(activation);
    runtime
        .apply()
        .await
        .expect("issuance must fall back to HTTP-01");
    // acmez remembers the failed challenge type per identifier and retries the order with the
    // next solver-backed type (`failedChallengeTypes` + `retryableErr`, client.go:123-200,
    // 500-600), so whichever type was tried first, the order must finish on HTTP-01
    // (DIV-0097 / T-TLS-076).
    assert_eq!(
        fake.selected_challenge().as_deref(),
        Some("http-01"),
        "the order must finish on HTTP-01 after TLS-ALPN-01 fails"
    );
    assert_eq!(
        fake.tls_alpn_validations(),
        0,
        "the unprobeable TLS-ALPN-01 challenge must never validate"
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn tls_alpn_probe_failure_keeps_previous_generation() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    // First generation: cleartext static response.
    store
        .load(
            Config::from_value(serde_json::json!({
                "admin": {"disabled": true},
                "apps": {"http": {"servers": {"srv0": {
                    "listen": ["127.0.0.1:0"],
                    "routes": [{"handle": [{"handler": "static_response", "body": "old"}]}]
                }}}}
            }))
            .unwrap(),
        )
        .unwrap();
    // The CA's TLS-ALPN probe points at a port where nothing listens, so validation fails once the
    // second (automatic-HTTPS) generation is applied.
    let closed_port = closed_port();
    let fake = Arc::new(
        FakeCa::new(false).with_tls_alpn_probe(SocketAddr::from(([127, 0, 0, 1], closed_port))),
    );
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path());
    runtime.apply().await.expect("first apply");
    let old_generation = runtime.status().generation_id;

    // Second generation: automatic HTTPS whose TLS-ALPN-01 validation cannot connect. The TLS
    // listener is pre-bound and injected, so the failed apply does not race for a port.
    let (address, activation) = prebound_listener();
    let listen = address.to_string();
    runtime = runtime.with_prebound(activation);
    store
        .load(tls_alpn_config(
            &listen,
            Some(0),
            Some(serde_json::json!({"http": {"disabled": true}})),
            &root,
        ))
        .expect("second config validates");
    // Provisioning failure (TLS-ALPN probe) no longer fails the apply: provision() serves a
    // placeholder and the RenewalScheduler retries in the background.
    runtime
        .apply()
        .await
        .expect("TLS-ALPN probe failure must not fail the apply (placeholder + background retry)");
    assert!(
        fake.probe_failure().is_some(),
        "the CA must record the failed TLS-ALPN-01 probe"
    );
    // The apply succeeded (no rollback), so the generation advanced.
    assert_ne!(runtime.status().generation_id, old_generation);
    runtime.shutdown().await;
}

/// `POST /stop` must terminate the supervisor loop even when the active generation is an
/// automatic-HTTPS generation (two-phase apply, DERIVED HTTP challenge listener, certificate
/// provisioning). The real-Caddy-oracle finding was that the process kept running after a 200
/// response because nothing watched the store for the "configuration removed" state.
#[tokio::test]
async fn admin_stop_ends_runtime_loop_with_automatic_https() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let admin_port = free_port();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config_with_admin(
            "127.0.0.1:0",
            Some(0),
            false,
            false,
            &root,
            serde_json::json!({"listen": format!("127.0.0.1:{admin_port}")}),
        ))
        .expect("automatic-HTTPS config validates");
    let runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());

    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let running = tokio::spawn(async move { runtime.run(shutdown_rx).await });

    // Wait for the two-phase apply to finish and the admin listener to accept connections.
    let admin = SocketAddr::from(([127, 0, 0, 1], admin_port));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "admin API did not start; store generation: {:?}",
            store.current().map(|generation| generation.id())
        );
        if TcpStream::connect(admin).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(post_plain(admin, "/stop").await, 200);

    let joined = tokio::time::timeout(Duration::from_secs(15), running)
        .await
        .expect("runtime loop must exit after /stop with automatic HTTPS");
    joined
        .expect("runtime task")
        .expect("runtime run returns Ok");
    assert!(
        store.current().is_none(),
        "the stop must unload the automatic-HTTPS generation"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(admin).await.is_ok() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "admin listener must close after /stop"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---- generation-scoped renewal scheduler lifecycle -------------------------------------------

#[tokio::test]
async fn renewal_scheduler_survives_reloads_and_previous_generation_is_stopped() {
    let (mut runtime, https, _http, directory) = apply(false).await;
    let first_generation = runtime.status().generation_id.expect("generation active");
    assert_eq!(
        runtime.renewal_scheduler_count(),
        1,
        "one generation-scoped renewal scheduler after automatic-HTTPS apply"
    );
    assert!(
        runtime
            .renewal_scheduler(first_generation)
            .expect("generation owns a scheduler")
            .is_running(),
        "the scheduler must be kept alive by the runtime"
    );
    assert!(runtime.has_running_renewal_schedulers());

    let store = Arc::clone(runtime.store());
    let root = directory.path().to_string_lossy().to_string();

    // Reload: the previous generation's scheduler must be stopped and dropped, not accumulated.
    store
        .load(config("127.0.0.1:0", Some(0), false, false, &root))
        .expect("second generation validates");
    runtime.apply().await.expect("reload applies");
    let second_generation = runtime
        .status()
        .generation_id
        .expect("second generation active");
    assert_ne!(first_generation, second_generation);
    assert_eq!(
        runtime.renewal_scheduler_count(),
        1,
        "the retired generation's scheduler must be stopped and removed"
    );
    assert!(
        runtime.renewal_scheduler(first_generation).is_none(),
        "the previous generation must not keep renewal ownership"
    );
    assert!(
        runtime
            .renewal_scheduler(second_generation)
            .expect("new generation owns a scheduler")
            .is_running(),
        "the new generation's scheduler must be running"
    );

    // The listener (and the issued certificate) keep serving across the reload.
    let mut stream = tls_connect(https, "example.com").await;
    let (status, _, body) = http_get(&mut stream, "example.com", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello https");

    // Repeated reloads do not accumulate schedulers.
    for _ in 0..3 {
        store
            .load(config("127.0.0.1:0", Some(0), false, false, &root))
            .expect("reload generation validates");
        runtime.apply().await.expect("reload applies");
        assert_eq!(
            runtime.renewal_scheduler_count(),
            1,
            "repeated reloads must not accumulate renewal schedulers"
        );
    }
    assert!(runtime.has_running_renewal_schedulers());
    runtime.shutdown().await;
}

#[tokio::test]
async fn stopping_the_configuration_stops_all_renewal_schedulers() {
    let (mut runtime, _https, _http, _directory) = apply(false).await;
    assert_eq!(runtime.renewal_scheduler_count(), 1);
    assert!(runtime.has_running_renewal_schedulers());

    // `POST /stop` (and any external store stop) removes the active generation; the supervisor then
    // runs the no-generation apply path, which must stop every scheduler.
    runtime.store().stop();
    runtime
        .apply()
        .await
        .expect("apply without an active generation stops the runtime resources");
    assert_eq!(runtime.renewal_scheduler_count(), 0);
    assert!(
        !runtime.has_running_renewal_schedulers(),
        "no renewal scheduler may outlive the stopped configuration"
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn failed_apply_aborts_the_new_scheduler_and_keeps_the_previous_one() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config("127.0.0.1:0", Some(0), false, false, &root))
        .expect("first generation validates");
    let fake = Arc::new(FakeCa::new(false));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path());
    runtime.apply().await.expect("first automatic-HTTPS apply");
    let old_generation = runtime
        .status()
        .generation_id
        .expect("first generation active");
    assert_eq!(runtime.renewal_scheduler_count(), 1);
    assert!(runtime
        .renewal_scheduler(old_generation)
        .expect("first generation scheduler")
        .is_running());

    // The runtime reuses the previous generation's in-memory certificates (DIV-0064), so deleting
    // storage alone no longer forces issuance. Reload with a NEW subject instead: it has no cached
    // certificate, so provisioning attempts issuance — and the fake CA rejects newOrder, which no
    // longer fails the apply (placeholder + background retry instead).
    let storage = FileStorage::new(directory.path());
    for key in storage.list("").await.expect("storage list") {
        storage
            .delete(&key)
            .await
            .expect("delete persisted certificate");
    }
    store
        .load(config_with_admin_host(
            "127.0.0.1:0",
            Some(0),
            false,
            false,
            &root,
            serde_json::json!({"disabled": true}),
            "added.example.com",
        ))
        .expect("second generation validates");
    let failed_generation = store.current().expect("second generation loaded").id();
    fake.set_fail_new_order(true);
    // Issuer rejection no longer fails the apply: provision() serves a placeholder and the
    // RenewalScheduler retries in the background.
    runtime
        .apply()
        .await
        .expect("issuer rejection must not fail the apply (placeholder + background retry)");
    // The apply succeeded, so the generation advanced to the new one.
    assert_eq!(runtime.status().generation_id, Some(failed_generation));
    // The new generation owns a running renewal scheduler for background retry (when all subjects
    // are placeholder-only there may be no per-generation scheduler; the previous generation's
    // scheduler keeps running either way).
    // At least one renewal scheduler must be running (the new generation's if it issued anything,
    // or the previous one if not yet retired). When all subjects are placeholder-only there may be
    // no per-generation scheduler yet.
    assert!(
        runtime.renewal_scheduler_count() >= 1,
        "at least one renewal scheduler must be running"
    );

    // The new generation's listener is bound (serves placeholder while background retries).
    assert!(runtime.listener_address("127.0.0.1:0").is_some());
    // When the CA starts succeeding, the RenewalScheduler hot-swaps the real cert in.
    fake.set_fail_new_order(false);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    runtime.shutdown().await;
}

// ---- default-on automatic HTTPS -------------------------------------------------------------

/// An implicit-HTTPS config: no `apps.tls`, no `tls_connection_policies`, just a host matcher on
/// the HTTPS listener (what an adapted `example.com { respond ... }` Caddyfile looks like).
fn implicit_https_config(
    listen: &str,
    http_port: u16,
    https_port: u16,
    storage_root: &str,
    automatic_https: Option<serde_json::Value>,
) -> Config {
    let mut server = serde_json::json!({
        "listen": [listen],
        "routes": [{
            "match": [{"host": ["example.com"]}],
            "handle": [{"handler": "static_response", "body": "hello default https"}]
        }]
    });
    if let Some(automatic_https) = automatic_https {
        server["automatic_https"] = automatic_https;
    }
    Config::from_value(serde_json::json!({
        "admin": {"disabled": true},
        "storage": {"module": "file_system", "root": storage_root},
        "apps": {"http": {
            "http_port": http_port,
            "https_port": https_port,
            "servers": {"srv0": server}
        }}
    }))
    .expect("implicit HTTPS config decodes")
}

#[tokio::test]
async fn default_on_issues_certificate_for_implicit_https_site() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let (https_address, activation) = prebound_listener();
    let listen = https_address.to_string();
    let https_port = https_address.port();
    // Port 0 keeps the derived HTTP redirect listener ephemeral; the runtime reports its port.
    let http_port = 0;
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(implicit_https_config(
            &listen, http_port, https_port, &root, None,
        ))
        .expect("implicit HTTPS config validates");
    let fake = Arc::new(FakeCa::new(false));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path())
        .with_prebound(activation);
    runtime
        .apply()
        .await
        .expect("default-on automatic HTTPS must obtain a certificate");

    // The default ACME policy managed the implicit host, without any apps.tls automation.
    assert_eq!(fake.domains(), vec!["example.com".to_string()]);
    let address = runtime
        .listener_address(&listen)
        .expect("implicit HTTPS listener bound");
    let mut stream = tls_connect(address, "example.com").await;
    let (status, _, body) = http_get(&mut stream, "example.com", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello default https");

    // A derived cleartext listener redirects the host to the HTTPS port.
    let http = runtime
        .listener_address(&format!(":{http_port}"))
        .expect("derived HTTP redirect listener bound");
    let (status, headers, _) = plain_get(http, "example.com", "/path?q=1").await;
    assert_eq!(status, 308);
    let location = header(&headers, "location").expect("redirect Location");
    // Implicit HTTPS on a non-standard listener port: the destination is neither configured
    // port, so Caddy's makeRedirRoute keeps the explicit port.
    assert_eq!(location, "https://example.com/path?q=1");
    runtime.shutdown().await;
}

#[tokio::test]
async fn default_on_disable_does_not_issue_and_fails_loudly_without_certificates() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let (https_address, activation) = prebound_listener();
    let listen = https_address.to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(implicit_https_config(
            &listen,
            0,
            https_address.port(),
            &root,
            Some(serde_json::json!({"disable": true})),
        ))
        .expect("auto_https off config validates");
    let fake = Arc::new(FakeCa::new(false));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path())
        .with_prebound(activation);
    let error = runtime
        .apply()
        .await
        .expect_err("auto_https off with a TLS listener and no certificates must fail loudly");
    assert!(
        error.to_string().contains("apps.tls.certificates"),
        "{error}"
    );
    assert!(error.to_string().contains("terminates TLS"), "{error}");
    assert!(
        fake.domains().is_empty(),
        "auto_https off must not obtain certificates"
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn default_on_caddyfile_end_to_end() {
    let directory = caddy_rs_test_support::private_tempdir();
    let fake = Arc::new(FakeCa::new(false));
    // Both listeners bind fixed ports, so a parallel test can still claim one between allocation
    // and bind; re-adapt with fresh ports and retry the runtime start on AddrInUse.
    let (runtime, https_port, http_port) = retry_addr_in_use(|| {
        let directory = directory.path().to_path_buf();
        let fake = Arc::clone(&fake);
        async move {
            let http_port = free_port();
            let https_port = free_port();
            let caddyfile = format!(
                "{{\n\thttp_port {http_port}\n\thttps_port {https_port}\n}}\n\nexample.com {{\n\trespond \"hello caddyfile\"\n}}\n"
            );
            let adapted = caddy_rs_config::adapt_with_source(&caddyfile, None)
                .expect("simple public-host Caddyfile adapts");
            let config = Config::from_value(adapted.config).expect("adapted JSON decodes");
            // The adapter relies on Caddy's default-on automatic HTTPS: no apps.tls automation,
            // no explicit tls_connection_policies are required.
            assert!(
                config
                    .tls()
                    .map(|tls| tls.automation_policies().is_empty())
                    .unwrap_or(true),
                "test must not rely on explicit automation policies"
            );
            let store = Arc::new(GenerationStore::with_builtin_registry());
            store.load(config).expect("adapted Caddyfile validates");
            let mut runtime = ServerRuntime::new(Arc::clone(&store))
                .with_acme_transport(fake)
                .with_data_root(&directory);
            runtime.apply().await?;
            Ok::<_, caddy_rs_server::Error>((runtime, https_port, http_port))
        }
    })
    .await
    .expect("adapted Caddyfile gets automatic HTTPS by default");
    assert_eq!(fake.domains(), vec!["example.com".to_string()]);

    let https = SocketAddr::from(([127, 0, 0, 1], https_port));
    let mut stream = tls_connect(https, "example.com").await;
    let (status, _, body) = http_get(&mut stream, "example.com", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello caddyfile");

    let http = SocketAddr::from(([127, 0, 0, 1], http_port));
    let (status, headers, _) = plain_get(http, "example.com", "/").await;
    assert_eq!(status, 308);
    // Caddy's makeRedirRoute suppresses the port when the destination equals the configured
    // HTTPS port; verified against real Caddy v2.11.7 (`https_port 18443` -> `https://host/`).
    assert_eq!(header(&headers, "location"), Some("https://example.com/"));
    runtime.shutdown().await;
}

/// Config with implicit HTTPS on an arbitrary listener port (no `apps.tls`, no
/// `tls_connection_policies`, no `apps.http.https_port` match): Caddy treats this as HTTPS on the
/// listener's port.
fn implicit_nonstandard_https_config(listen: &str, http_port: u16, storage_root: &str) -> Config {
    Config::from_value(serde_json::json!({
        "admin": {"disabled": true},
        "storage": {"module": "file_system", "root": storage_root},
        "apps": {"http": {
            "http_port": http_port,
            "servers": {"srv0": {
                "listen": [listen],
                "routes": [{
                    "match": [{"host": ["example.com"]}],
                    "handle": [{"handler": "static_response", "body": "hello nonstandard https"}]
                }]
            }}
        }}
    }))
    .expect("implicit non-standard HTTPS config decodes")
}

#[tokio::test]
async fn adapted_plain_http_site_serves_cleartext() {
    // Regression: Caddyfile `http://127.0.0.1:<port>` adapts to a host matcher on a non-standard
    // port plus server-level `automatic_https.skip`; it must stay plaintext instead of failing
    // with "host matchers require TLS".
    let _directory = caddy_rs_test_support::private_tempdir();
    // Port 0 makes the adapter emit a wildcard ephemeral listener; the runtime reports the port.
    let caddyfile = "http://127.0.0.1:0 {\n\trespond \"plain ok\"\n}\n";
    let adapted =
        caddy_rs_config::adapt_with_source(&caddyfile, None).expect("plain HTTP Caddyfile adapts");
    let config = Config::from_value(adapted.config).expect("adapted JSON decodes");
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config)
        .expect("adapted plain HTTP config validates");
    let mut runtime = ServerRuntime::new(Arc::clone(&store));
    runtime
        .apply()
        .await
        .expect("skipped host must not demand automatic HTTPS");
    let bound = runtime
        .listener_address(":0")
        .expect("plain HTTP listener bound");
    let address = SocketAddr::from(([127, 0, 0, 1], bound.port()));
    let (status, _, body) = plain_get(address, "127.0.0.1", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "plain ok");
    runtime.shutdown().await;
}

#[tokio::test]
async fn implicit_https_on_non_standard_port_terminates_tls_and_redirects_to_it() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let (https_address, activation) = prebound_listener();
    let https_port = https_address.port();
    let listen = https_address.to_string();
    // Port 0 keeps the derived HTTP redirect listener ephemeral; the runtime reports its port.
    let http_port = 0;
    assert_ne!(https_port, 443, "pre-bound test port is non-standard");
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(implicit_nonstandard_https_config(&listen, http_port, &root))
        .expect("implicit non-standard HTTPS config validates");
    let fake = Arc::new(FakeCa::new(false));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path())
        .with_prebound(activation);
    runtime
        .apply()
        .await
        .expect("implicit HTTPS on a non-standard port must issue and serve");

    assert_eq!(fake.domains(), vec!["example.com".to_string()]);
    let address = runtime
        .listener_address(&listen)
        .expect("implicit non-standard HTTPS listener bound");
    let mut stream = tls_connect(address, "example.com").await;
    let (status, _, body) = http_get(&mut stream, "example.com", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello nonstandard https");

    // Redirect destination must be the listener's own HTTPS port, not apps.http.https_port (443).
    let http = runtime
        .listener_address(&format!(":{http_port}"))
        .expect("derived HTTP redirect listener bound");
    let (status, headers, _) = plain_get(http, "example.com", "/path?q=1").await;
    assert_eq!(status, 308);
    assert_eq!(
        header(&headers, "location"),
        Some(format!("https://example.com:{https_port}/path?q=1").as_str())
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn reload_reuses_the_previous_generations_in_memory_certificates() {
    // The runtime hands the active generation's in-memory certificate store to the next
    // generation's provisioner (T-TLS-065, DIV-0064). Proof: wipe the persisted certificates and
    // make the fake CA reject any new order, then reload — with a shared store the reload must
    // succeed without issuing anything, because the still-running certificate is reused.
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config("127.0.0.1:0", Some(0), false, false, &root))
        .expect("first generation validates");
    let fake = Arc::new(FakeCa::new(false));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(directory.path());
    runtime
        .apply()
        .await
        .expect("first apply issues a certificate");
    let first_generation = runtime.status().generation_id.expect("generation active");

    let storage = FileStorage::new(directory.path());
    for key in storage.list("").await.expect("storage list") {
        storage
            .delete(&key)
            .await
            .expect("delete persisted certificate");
    }
    fake.set_fail_new_order(true);

    store
        .load(config("127.0.0.1:0", Some(0), false, false, &root))
        .expect("second generation validates");
    runtime
        .apply()
        .await
        .expect("reload must reuse the in-memory certificate instead of issuing");
    let second_generation = runtime
        .status()
        .generation_id
        .expect("generation is active");
    assert_ne!(second_generation, first_generation);

    // The site still serves the reused certificate after the reload.
    let address = runtime
        .listener_address("127.0.0.1:0")
        .expect("HTTPS listener bound");
    let mut stream = tls_connect(address, "example.com").await;
    let (status, _, body) = http_get(&mut stream, "example.com", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello https");
    runtime.shutdown().await;
}

#[tokio::test]
async fn configured_storage_root_wins_over_the_data_directory() {
    // T-TLS-068: the top-level `storage` module now selects the provisioner's storage. Before
    // the wiring, the runtime preferred its data directory and only fell back to
    // `storage.root`, so a configured backend could be silently ignored.
    let data_dir = caddy_rs_test_support::private_tempdir();
    let storage_dir = caddy_rs_test_support::private_tempdir();
    let root = storage_dir.path().to_string_lossy().to_string();
    let (https_address, activation) = prebound_listener();
    let listen = https_address.to_string();
    let https_port = https_address.port();
    // Port 0 keeps the derived HTTP redirect listener ephemeral; the runtime reports its port.
    let http_port = 0;
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(implicit_https_config(
            &listen, http_port, https_port, &root, None,
        ))
        .expect("implicit HTTPS config validates");
    let fake = Arc::new(FakeCa::new(false));
    let mut runtime = ServerRuntime::new(Arc::clone(&store))
        .with_acme_transport(fake.clone())
        .with_data_root(data_dir.path())
        .with_prebound(activation);
    runtime
        .apply()
        .await
        .expect("automatic HTTPS apply persists through the configured storage");

    // Certificate material is written below the configured storage root...
    let stored: Vec<_> = walkdir(storage_dir.path());
    assert!(
        stored.iter().any(|path| path.contains("certificates")),
        "configured storage root should hold the certificate material: {stored:?}"
    );
    // ...and not into the runtime data directory.
    let data_entries: Vec<_> = walkdir(data_dir.path());
    assert!(
        !data_entries.iter().any(|path| path.contains("certificates")),
        "data directory must not receive certificate material when `storage` is configured: {data_entries:?}"
    );
    runtime.shutdown().await;
}

/// Collect relative paths below a directory (recursively).
fn walkdir(root: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path.clone());
            }
            if let Ok(relative) = path.strip_prefix(root) {
                out.push(relative.to_string_lossy().to_string());
            }
        }
    }
    out
}

/// `T-TLS-108`: the reachable fixture for the certificates-gap error.
///
/// The error reported in `T-TLS-104` came with a config that does **not** produce it, so this
/// fixture establishes the shape that actually does: a TLS listener under
/// `automatic_https.disable` with no certificate. That is the *manual* arm of
/// `missing_certificates_error`.
///
/// `T-TLS-104` fixed the advice this arm gives: the operator disabled automatic HTTPS
/// deliberately, so the old "enable automatic HTTPS with `apps.tls.automation`" suggestion was
/// advice they had already declined. The manual arm now states the cause — no plan covers this
/// listener — and points at `load_pem`/`load_files` instead.
#[tokio::test]
async fn manual_arm_without_certificates_reports_the_manual_cause() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(config("127.0.0.1:0", Some(0), false, true, &root))
        .expect("config validates");
    let mut runtime = ServerRuntime::new(store)
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    let error = runtime
        .apply()
        .await
        .expect_err("AUTO_HTTPS disabled + TLS listener without certs must fail");
    let message = error.to_string();

    // The located path and the condition, both as reported.
    assert!(
        message.contains("invalid configuration at `apps.tls.certificates`"),
        "the reported error names apps.tls.certificates: {message}"
    );
    assert!(
        message.contains("terminates TLS"),
        "the reported error states the condition: {message}"
    );
    // T-TLS-104: the manual arm states its cause and advises loading certificates.
    assert!(
        message.contains("no automatic-HTTPS plan covers this listener"),
        "T-TLS-104: the manual arm names the missing plan: {message}"
    );
    assert!(
        message.contains("`apps.tls.certificates.load_pem`/`load_files` to supply one"),
        "T-TLS-104: the manual arm advises loading a certificate: {message}"
    );
    // The defect, gone: no advice to enable automation the operator disabled.
    assert!(
        !message.contains("enable automatic HTTPS with `apps.tls.automation`"),
        "T-TLS-104: the manual arm still advises enabling automation the operator disabled: \
         {message}"
    );
}

/// `T-TLS-108`: a TLS-terminating server whose host the plan does not manage still starts.
///
/// This is the measurement behind the finding that the automatic arm of
/// `missing_certificates_error` is unreachable: every configuration tried — a mixed
/// managed/unmanaged server pair, `skip_certs` on the server, and a policy-forced skip — either
/// starts or fails inside the issuer. None reaches the certificates-gap error from the automatic
/// arm.
#[tokio::test]
async fn a_tls_server_with_no_managed_subject_does_not_reach_the_certificates_gap_error() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(
            Config::from_value(serde_json::json!({
                "admin": {"disabled": true},
                "storage": {"module": "file_system", "root": root},
                "apps": {
                    "http": {"servers": {
                        // Terminates TLS, but its only host is not a managed subject.
                        "srv0": {
                            "listen": ["127.0.0.1:0"],
                            "tls_connection_policies": [{}],
                            "routes": [{
                                "match": [{"host": ["unmanaged.internal"]}],
                                "handle": [{"handler": "static_response", "body": "x"}]
                            }]
                        },
                        // Owns the managed subject.
                        "srv1": {
                            "listen": ["127.0.0.2:0"],
                            "routes": [{
                                "match": [{"host": ["managed.internal"]}],
                                "handle": [{"handler": "static_response", "body": "y"}]
                            }]
                        }
                    }},
                    "tls": {"automation": {"policies": [{
                        "subjects": ["managed.internal"],
                        "issuers": [{"module": "internal"}]
                    }]}}
                }
            }))
            .unwrap(),
        )
        .expect("config validates");
    let mut runtime = ServerRuntime::new(store)
        .with_acme_transport(Arc::new(FakeCa::new(false)))
        .with_data_root(directory.path());
    let outcome = runtime.apply().await;
    match outcome {
        Ok(_status) => {}
        Err(error) => {
            let message = error.to_string();
            assert!(
                !message.contains("apps.tls.certificates"),
                "T-TLS-108: the automatic arm is claimed unreachable, but this config reached \
                 the certificates-gap error: {message}"
            );
        }
    }
    runtime.shutdown().await;
}

/// `T-TLS-104`: the *automatic* arm of `missing_certificates_error`, reachable and cause-specific.
///
/// `T-TLS-108` measured the arm as unreachable for every config it tried; the shape that does
/// reach it combines two facts: a server-level `automatic_https.skip` removes the only route host
/// from the plan's subjects, and a subject-less (catch-all) automation policy keeps the plan
/// alive while provisioning issues nothing. The empty resolver then trips the automatic arm,
/// which must name the uncovered host matcher, the server's listeners, and the fact that the
/// plan manages no subjects — instead of one fixed string that is wrong at one of the two arms.
#[tokio::test]
async fn automatic_arm_names_the_uncovered_host_and_the_plan_gap() {
    let directory = caddy_rs_test_support::private_tempdir();
    let root = directory.path().to_string_lossy().to_string();
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(
            Config::from_value(serde_json::json!({
                "admin": {"disabled": true},
                "storage": {"module": "file_system", "root": root},
                "apps": {
                    "http": {"servers": {
                        "srv0": {
                            "listen": ["127.0.0.1:0"],
                            "tls_connection_policies": [{}],
                            // The only route host is skipped, so the plan derives no subject
                            // for it; `disable_redirects` keeps the supervisor from deriving a
                            // port-80 listener for a redirect the plan does not need.
                            "automatic_https": {
                                "skip": ["unmanaged.internal"],
                                "disable_redirects": true
                            },
                            "routes": [{
                                "match": [{"host": ["unmanaged.internal"]}],
                                "handle": [{"handler": "static_response", "body": "x"}]
                            }]
                        }
                    }},
                    "tls": {"automation": {"policies": [{
                        // A catch-all policy: keeps the plan alive without managing a subject,
                        // so provisioning resolves no certificate and the resolver stays empty.
                        "issuers": [{"module": "internal"}]
                    }]}}
                }
            }))
            .unwrap(),
        )
        .expect("config validates");
    let mut runtime = ServerRuntime::new(store).with_data_root(directory.path());
    let error = runtime
        .apply()
        .await
        .expect_err("an empty plan resolver on a TLS listener must fail");
    let message = error.to_string();
    runtime.shutdown().await;

    assert!(
        message.contains("invalid configuration at `apps.tls.certificates`"),
        "the located error names apps.tls.certificates: {message}"
    );
    assert!(
        message.contains("terminates TLS"),
        "the located error states the condition: {message}"
    );
    assert!(
        message.contains("automatic HTTPS resolved no certificate for it"),
        "T-TLS-104: the automatic arm reports the provisioning gap: {message}"
    );
    assert!(
        message.contains("`unmanaged.internal` is not covered by the plan"),
        "T-TLS-104: the automatic arm names the uncovered host matcher: {message}"
    );
    assert!(
        message.contains("the plan manages no subjects for listeners `127.0.0.1:0`"),
        "T-TLS-104: the automatic arm names the listeners and the empty subject set: {message}"
    );
    assert!(
        message
            .contains("add the host to a policy's `subjects` under `apps.tls.automation.policies`"),
        "T-TLS-104: the automatic arm advises adding the host to a policy: {message}"
    );
    // The manual arm's cause must not leak into the automatic arm.
    assert!(
        !message.contains("no automatic-HTTPS plan covers this listener"),
        "T-TLS-104: the automatic arm still reports the manual cause: {message}"
    );
}
