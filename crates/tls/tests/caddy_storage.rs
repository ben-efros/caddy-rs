//! Compatibility test: load a Caddy/CertMagic data-directory layout created in a temp dir.
//!
//! The fixture tree under `tests/fixtures/caddy-data` mirrors the real layout Caddy writes:
//!
//! ```text
//! certificates/acme-v02.api.letsencrypt.org-directory/example.com/example.com.{crt,key,json}
//! certificates/local/wildcard_.example.net/wildcard_.example.net.{crt,key,json}
//! ```

use std::path::Path;

use caddy_rs_tls::{
    caddy_certificate_storage_name, caddy_issuer_key, CertificateStorage, FileStorage,
    StoredCertificate,
};

fn fixture_directory() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/caddy-data")
}

/// Recursively copy a fixture tree (files only) into `destination`.
fn copy_tree(source: &Path, destination: &Path) {
    std::fs::create_dir_all(destination).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn fixture_certificate(name: &str) -> StoredCertificate {
    StoredCertificate {
        domains: vec![name.to_string()],
        certificate_pem: vec![
            "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----".to_string(),
        ],
        private_key_pem: "-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----"
            .to_string(),
        token_key: None,
        not_after_unix: 1,
        issuer_data: None,
        metadata_extra: Default::default(),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn private_key_and_directories_are_owner_only_even_with_permissive_umask() {
    if std::env::var_os("CADDY_TLS_UMASK_CHILD").is_some() {
        use std::os::unix::fs::PermissionsExt;
        let temporary = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(temporary.path());
        let key = format!("{}/owned.example", caddy_issuer_key("local"));
        storage
            .store(&key, &fixture_certificate("owned.example"))
            .await
            .unwrap();

        let directory = temporary
            .path()
            .join("certificates")
            .join("local")
            .join("owned.example");
        let key_path = directory.join("owned.example.key");
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg("umask 000; exec \"$1\" --exact \"$2\"")
        .arg("sh")
        .arg(exe)
        .arg("private_key_and_directories_are_owner_only_even_with_permissive_umask")
        .env("CADDY_TLS_UMASK_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "umask child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn existing_loose_key_is_replaced_owner_only_and_tightened() {
    use std::os::unix::fs::PermissionsExt;

    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary
        .path()
        .join("certificates")
        .join("local")
        .join("loose.example");
    std::fs::create_dir_all(&directory).unwrap();
    let key_path = directory.join("loose.example.key");
    std::fs::write(&key_path, b"old").unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let storage = FileStorage::new(temporary.path());
    storage
        .store("local/loose.example", &fixture_certificate("loose.example"))
        .await
        .unwrap();

    assert_eq!(
        std::fs::metadata(key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[tokio::test]
async fn overwriting_hard_linked_loose_key_does_not_leave_old_alias_loose() {
    use std::os::unix::fs::PermissionsExt;

    let temporary = tempfile::tempdir().unwrap();
    let alias = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("certificates/local/hardlink.example");
    std::fs::create_dir_all(&directory).unwrap();
    let key_path = directory.join("hardlink.example.key");
    std::fs::write(&key_path, b"old-key").unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let alias_path = alias.path().join("old-key.alias");
    std::fs::hard_link(&key_path, &alias_path).unwrap();

    let storage = FileStorage::new(temporary.path());
    storage
        .store(
            "local/hardlink.example",
            &fixture_certificate("hardlink.example"),
        )
        .await
        .unwrap();

    assert_eq!(
        std::fs::metadata(&alias_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[tokio::test]
async fn fresh_absolute_relative_and_existing_roots_are_supported() {
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().unwrap();

    let fresh = parent.path().join("fresh");
    let storage = FileStorage::new(&fresh);
    storage
        .store("local/root.example", &fixture_certificate("root.example"))
        .await
        .unwrap();
    assert_eq!(
        std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let absolute = parent.path().join("absolute");
    std::fs::create_dir(&absolute).unwrap();
    let storage = FileStorage::new(&absolute);
    storage
        .store(
            "local/absolute.example",
            &fixture_certificate("absolute.example"),
        )
        .await
        .unwrap();

    let relative =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target-private-relative-test");
    let _ = std::fs::remove_dir_all(&relative);
    let storage = FileStorage::new(&relative);
    storage
        .store(
            "local/relative.example",
            &fixture_certificate("relative.example"),
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::metadata(&relative).unwrap().permissions().mode() & 0o777,
        0o700
    );
    std::fs::remove_dir_all(&relative).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_certificate_directory_is_rejected() {
    use std::os::unix::fs::symlink;

    let temporary = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let certificates = temporary.path().join("certificates");
    std::fs::create_dir_all(certificates.join("local")).unwrap();
    std::fs::remove_dir(certificates.join("local")).unwrap();
    symlink(outside.path(), certificates.join("local")).unwrap();

    let storage = FileStorage::new(temporary.path());
    let result = storage
        .store(
            "local/symlink.example",
            &fixture_certificate("symlink.example"),
        )
        .await;

    assert!(result.is_err(), "symlinked certificate directory must fail");
    assert!(
        !outside
            .path()
            .join("symlink.example/symlink.example.key")
            .exists(),
        "key must not be written outside the storage root"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn private_key_write_error_is_returned_and_no_key_remains() {
    let storage = FileStorage::new("/proc");
    let result = storage
        .store(
            "local/read-only.example",
            &fixture_certificate("read-only.example"),
        )
        .await;
    assert!(result.is_err(), "read-only /proc storage must fail closed");

    assert!(
        !std::path::Path::new("/proc/certificates/local/read-only.example/read-only.example.key")
            .exists(),
        "failed private-key write must not leave key material"
    );
}

#[tokio::test]
async fn loads_caddy_layout_fixture_tree_from_temp_dir() {
    let temporary = tempfile::tempdir().unwrap();
    copy_tree(&fixture_directory(), temporary.path());
    let storage = FileStorage::new(temporary.path());

    let mut keys = storage.list("").await.unwrap();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "127.0.0.1-14000-dir/acme-metadata.pebble.test".to_string(),
            "acme-v02.api.letsencrypt.org-directory/example.com".to_string(),
            "local/*.example.net".to_string(),
        ]
    );

    let certificate = storage
        .load("acme-v02.api.letsencrypt.org-directory/example.com")
        .await
        .unwrap()
        .expect("fixture certificate should load");
    assert_eq!(
        certificate.domains,
        vec!["example.com".to_string(), "www.example.com".to_string()]
    );
    assert_eq!(certificate.not_after_unix, 1_775_001_600); // 2026-04-01T00:00:00Z
    assert_eq!(certificate.certificate_pem.len(), 2, "leaf plus CA");
    assert!(certificate.private_key_pem.contains("PRIVATE KEY"));

    let wildcard = storage
        .load("local/*.example.net")
        .await
        .unwrap()
        .expect("wildcard fixture should load");
    assert_eq!(wildcard.domains, vec!["*.example.net".to_string()]);
    assert_eq!(wildcard.not_after_unix, 1_784_073_600); // 2026-07-15T00:00:00Z
}

#[tokio::test]
async fn writes_caddy_layout_and_reloads_it() {
    let temporary = tempfile::tempdir().unwrap();
    copy_tree(&fixture_directory(), temporary.path());
    let storage = FileStorage::new(temporary.path());

    // Round-trip the fixture certificate under a new issuer/name.
    let source = storage
        .load("acme-v02.api.letsencrypt.org-directory/example.com")
        .await
        .unwrap()
        .expect("fixture certificate should load");
    let stored = StoredCertificate {
        domains: vec!["stored.example.org".to_string()],
        ..source
    };
    let key = format!("{}/stored.example.org", caddy_issuer_key("local"));
    storage.store(&key, &stored).await.unwrap();

    let directory = temporary
        .path()
        .join("certificates")
        .join("local")
        .join(caddy_certificate_storage_name("stored.example.org"));
    let expected = directory.join("stored.example.org.crt");
    assert!(expected.is_file(), "expected `{}`", expected.display());
    assert!(directory.join("stored.example.org.key").is_file());
    assert!(directory.join("stored.example.org.json").is_file());
    // Written files are pure PEM / JSON, so Caddy tooling can inspect them.
    let chain = std::fs::read_to_string(&expected).unwrap();
    assert_eq!(chain.matches("-----BEGIN CERTIFICATE-----").count(), 2);
    let metadata = std::fs::read_to_string(directory.join("stored.example.org.json")).unwrap();
    assert!(metadata.contains("\"stored.example.org\""));

    let reloaded = storage.load(&key).await.unwrap().unwrap();
    assert_eq!(reloaded.domains, vec!["stored.example.org".to_string()]);
    assert_eq!(reloaded.not_after_unix, 1_775_001_600);
    assert_eq!(reloaded.certificate_pem, stored.certificate_pem);
    assert_eq!(
        reloaded.private_key_pem,
        stored.private_key_pem.trim_end().to_string()
    );
}

#[tokio::test]
async fn a_realistic_caddy_data_directory_is_reused_without_conversion() {
    // Simulates the migration scenario from DIV-0013: an existing Caddy data directory is pointed
    // at directly and its certificates are read back.
    let temporary = tempfile::tempdir().unwrap();
    copy_tree(&fixture_directory(), temporary.path());
    let storage = FileStorage::new(temporary.path());

    let all = storage
        .list("acme-v02.api.letsencrypt.org-directory/")
        .await
        .unwrap();
    assert_eq!(
        all,
        vec!["acme-v02.api.letsencrypt.org-directory/example.com".to_string()]
    );
    let local = storage.list("local/").await.unwrap();
    assert_eq!(local, vec!["local/*.example.net".to_string()]);
}

/// The `127.0.0.1-14000-dir/acme-metadata.pebble.test` fixture was written by the pinned Caddy
/// v2.11.9 oracle (`external/caddy`, certmagic v0.25.6) after an ACME issuance against a local
/// Pebble CA that advertises ARI. Its `.json` is therefore a genuine `CertificateResource`
/// document, including `issuer_data.renewal_info` with `suggestedWindow`, `_uniqueIdentifier`,
/// `_retryAfter` and `_selectedTime`. Loading it and storing it back through caddy-rs storage must
/// reproduce the exact bytes Caddy wrote, so a real Caddy data directory round-trips without loss.
#[tokio::test]
async fn real_caddy_acme_metadata_round_trips_byte_for_byte() {
    const ISSUER: &str = "127.0.0.1-14000-dir";
    const NAME: &str = "acme-metadata.pebble.test";
    const KEY: &str = "127.0.0.1-14000-dir/acme-metadata.pebble.test";

    let temporary = tempfile::tempdir().unwrap();
    copy_tree(&fixture_directory(), temporary.path());
    let storage = FileStorage::new(temporary.path());
    let metadata_path = temporary
        .path()
        .join("certificates")
        .join(ISSUER)
        .join(NAME)
        .join(format!("{NAME}.json"));
    let caddy_document = std::fs::read_to_string(&metadata_path).unwrap();

    let stored = storage.load(KEY).await.unwrap().expect("fixture loads");
    assert_eq!(stored.domains, vec![NAME.to_string()]);
    let issuer_data = stored.issuer_data.as_ref().expect("issuer_data preserved");
    // acmez `acme.Certificate` (`mholt/acmez/v3/acme/certificate.go:34-64`).
    assert_eq!(
        issuer_data["url"],
        "https://127.0.0.1:14000/certZ/6ff5c62f807e373d"
    );
    assert_eq!(issuer_data["ca"], "https://127.0.0.1:14000/dir");
    assert_eq!(
        issuer_data["account"],
        "https://127.0.0.1:14000/my-account/6a6c7b104c35bf51"
    );
    // acmez `acme.RenewalInfo` (`mholt/acmez/v3/acme/ari.go:40-89`).
    assert_eq!(
        issuer_data["renewal_info"]["suggestedWindow"],
        serde_json::json!({
            "start": "2027-01-07T22:24:33Z",
            "end": "2027-01-09T22:24:33Z"
        })
    );
    assert_eq!(
        issuer_data["renewal_info"]["_uniqueIdentifier"],
        "HUs42kCEEnTySLdsFZee9Zyc73E.b_XGL4B-Nz0"
    );
    assert_eq!(
        issuer_data["renewal_info"]["_retryAfter"],
        "2026-11-09T20:24:34.533380417-08:00"
    );
    assert_eq!(
        issuer_data["renewal_info"]["_selectedTime"],
        "2027-01-09T04:31:31Z"
    );

    // Round-trip untouched; the document must be byte-identical to what Caddy wrote.
    storage.store(KEY, &stored).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(&metadata_path).unwrap(),
        caddy_document
    );
}
