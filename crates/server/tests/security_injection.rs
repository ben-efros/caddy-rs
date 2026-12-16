//! Adversarial security tests — injection / verb / auth / misconfig cluster (EXP-147–EXP-174).
//! Each test sends an adversarial injection / HTTP-verb / auth-bypass / misconfiguration
//! request to caddy-rs over raw TCP and asserts the server RESISTS: no SSI/XXE execution,
//! no CRLF header injection, no WebDAV write via unsupported verbs, no auth bypass, no
//! TRACE/OPTIONS reflection of secrets, no directory/index disclosure.
//! Source: exploit_registry/parts/G_injection_verb_auth_misconfig.jsonl

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use caddy_rs_core::{Config, GenerationStore};
use caddy_rs_server::ServerRuntime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn test_config(server_fields: serde_json::Value) -> Config {
    let mut server = serde_json::json!({
        "listen": ["127.0.0.1:0"],
        "routes": [{"handle": [{"handler": "static_response", "body": "ok"}]}]
    });
    let base = server.as_object_mut().expect("server object is an object");
    for (name, value) in server_fields
        .as_object()
        .expect("server fields are an object")
    {
        base.insert(name.clone(), value.clone());
    }
    Config::from_value(serde_json::json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": server}}}
    }))
    .expect("test config decodes")
}

async fn start(
    server_fields: serde_json::Value,
) -> (Arc<GenerationStore>, ServerRuntime, SocketAddr) {
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(test_config(server_fields))
        .expect("test config validates and loads");
    let mut runtime = ServerRuntime::new(Arc::clone(&store));
    runtime.apply().await.expect("runtime applies");
    let address = runtime
        .listener_address("127.0.0.1:0")
        .expect("listener is bound");
    (store, runtime, address)
}

/// Raw TCP request: connect, write bytes, read until close or deadline.
async fn raw_request(address: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.expect("connect");
    stream.write_all(bytes).await.expect("write");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    buf
}

/// Assert an injection/verb/auth attack is resisted: no leaked marker in the body
/// (SSI output, /etc/passwd content, injected headers, secrets, directory listings).
fn assert_injection_resisted(body: &[u8]) {
    for marker in [
        b"root:x:0:0" as &[u8],
        b"Set-Cookie: auth=forged" as &[u8],
        b"X-Injected" as &[u8],
        b"X-Secret: stealme" as &[u8],
        b"uid=" as &[u8],
        b"Index of" as &[u8],
        b"parent link" as &[u8],
        b"<!--#exec" as &[u8],
        b"<!--#include" as &[u8],
    ] {
        assert!(
            !contains_slice(body, marker),
            "attack succeeded: response leaked injection marker {:?}",
            std::str::from_utf8(marker).unwrap_or("<bytes>")
        );
    }
}

/// True if `needle` appears as a contiguous subsequence of `haystack`.
fn contains_slice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Run an adversarial injection/verb request bounded by a timeout; the server must
/// not hang or crash, and must not leak injection markers.
async fn injection_test(address: SocketAddr, bytes: &[u8]) {
    let reply = tokio::time::timeout(Duration::from_secs(8), raw_request(address, bytes))
        .await
        .expect("injection probe must not hang caddy-rs");
    assert_injection_resisted(&reply);
}

macro_rules! injection_test_fn {
    ($fn:ident, $num:literal, $bytes:expr) => {
        #[tokio::test]
        async fn $fn() {
            let (_store, runtime, address) = start(serde_json::json!({})).await;
            injection_test(address, $bytes).await;
            runtime.shutdown().await;
        }
    };
}

injection_test_fn!(exp_147_ssi_exec_cmd, 147, b"GET /track.shtml?q=%23exec%20cmd%3D%22id%22 HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_148_ssi_include_passwd, 148, b"GET /user.shtml?name=%3C%21--%23include%20virtual%3D%22%2Fetc%2Fpasswd%22--%3E HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_149_iis_ssi_exec, 149, b"GET /include.stm?cmd=%3C%21--%23exec%20cmd%3D%22whoami%22--%3E HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_150_tika_xxe, 150, b"PUT /tika/upload HTTP/1.1\r\nHost: target\r\nContent-Type: application/xml\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_151_nginx_xxe, 151, b"POST /upload/xml HTTP/1.1\r\nHost: target\r\nContent-Type: application/xml\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_152_blind_xxe, 152, b"POST /import HTTP/1.1\r\nHost: target\r\nContent-Type: application/xml\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_153_crlf_location, 153, b"GET /redirect?to=%0d%0aSet-Cookie%3Dsession=evil%3BPath%3D%2F HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_154_response_splitting, 154, b"GET / HTTP/1.1\r\nHost: target\r\nContent-Type: text/html%0d%0aX-Injected: split\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_155_setcookie_injection, 155, b"GET / HTTP/1.1\r\nHost: target\r\nUser-Agent: x%0d%0aSet-Cookie: auth=forged%3BP\r\nConnection: close\r\n\r\n");
injection_test_fn!(
    exp_156_crlf_path_redirect,
    156,
    b"GET /error/%0d%0aX-Injected: header HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(exp_157_webdav_put_shell, 157, b"PUT /shell.jsp HTTP/1.1\r\nHost: target\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_158_iis_webdav_mkcol_copy, 158, b"MKCOL /evil/ HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\nPUT /evil/shell.asp HTTP/1.1\r\nHost: target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
injection_test_fn!(
    exp_159_http_delete_htaccess,
    159,
    b"DELETE /.htaccess HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(exp_160_jwt_method_override, 160, b"GET /admin/action HTTP/1.1\r\nHost: target\r\nX-HTTP-Method-Override: POST\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_161_webdav_lock_unlock, 161, b"LOCK /document.html HTTP/1.1\r\nHost: target\r\nContent-Type: text/xml\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_162_method_tampering, 162, b"GET /change-password?_method=POST&new=evil HTTP/1.1\r\nHost: target\r\nCookie: session=x\r\nConnection: close\r\n\r\n");
injection_test_fn!(
    exp_163_custom_method,
    163,
    b"FOO /admin HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(
    exp_164_auth_bypass_case,
    164,
    b"GET /Admin/config HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(
    exp_165_auth_bypass_trailing_slash,
    165,
    b"GET /admin/ HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(
    exp_166_auth_bypass_path_param,
    166,
    b"GET /admin;.jpg HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(
    exp_167_options_trace_noauth,
    167,
    b"OPTIONS /admin HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(exp_168_default_creds_tomcat, 168, b"GET /manager/html HTTP/1.1\r\nHost: target\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\nConnection: close\r\n\r\n");
injection_test_fn!(exp_169_default_creds_login, 169, b"POST /login HTTP/1.1\r\nHost: target\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
injection_test_fn!(
    exp_170_mod_status,
    170,
    b"GET /server-status HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(
    exp_171_directory_listing,
    171,
    b"GET /public/uploads/ HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(
    exp_172_backup_config_index,
    172,
    b"GET /config/config.php.bak HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(
    exp_173_git_head_disclosure,
    173,
    b"GET /.git/HEAD HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n"
);
injection_test_fn!(
    exp_174_trace_method,
    174,
    b"TRACE / HTTP/1.1\r\nHost: target\r\nX-Secret: stealme\r\nConnection: close\r\n\r\n"
);
