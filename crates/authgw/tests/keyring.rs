//! Integration tests for the signer keyring: 0600 atomic install, hardened reads (symlink
//! refusal and swap fail-closed), racing first-start convergence, rotation with a bounded
//! overlap, retirement, and the fail-closed length check.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use caddy_rs_authgw::{
    FileSignerKeyring, KeyAlg, KeyStatus, KeyringError, SignerKeyring, SigningKey,
};
use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// One key file in the keyring directory (there is exactly one on a fresh open).
fn key_files(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read key directory")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect();
    paths.sort();
    paths
}

fn open_keyring(dir: &TempDir, alg: KeyAlg) -> FileSignerKeyring {
    FileSignerKeyring::open(dir.path(), alg).expect("open keyring")
}

fn error_message(error: &KeyringError) -> String {
    error.to_string()
}

/// Acceptance case (a): the key file is created with mode 0600 and is a regular file.
#[cfg(unix)]
#[test]
fn key_file_is_created_mode_0600() {
    for alg in [KeyAlg::Es256, KeyAlg::Rs256] {
        let dir = TempDir::new().expect("tempdir");
        let keyring = open_keyring(&dir, alg);
        let files = key_files(dir.path());
        assert_eq!(files.len(), 1, "{alg}: exactly one key file");
        let metadata = fs::symlink_metadata(&files[0]).expect("symlink_metadata");
        assert!(
            metadata.file_type().is_file(),
            "{alg}: the key file is a regular file"
        );
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "{alg}: key file mode is 0600, got 0o{mode:03o} at {}",
            files[0].display()
        );
        assert_eq!(keyring.active().expect("active").alg(), alg);
    }
}

/// Acceptance case (b), first half: a symlink planted at the final path component is refused
/// fail-closed (the attacker's key is not adopted, and no file is clobbered).
#[cfg(unix)]
#[test]
fn symlink_at_key_path_is_refused() {
    let dir = TempDir::new().expect("tempdir");
    let keyring = open_keyring(&dir, KeyAlg::Es256);
    let victim = key_files(dir.path()).remove(0);
    let victim_kid = keyring.active().expect("active").kid().to_string();

    // The attacker's key: a second keyring elsewhere, its key file moved next to the victim's
    // directory so the symlink target is a perfectly valid regular key file.
    let attacker_dir = TempDir::new().expect("attacker tempdir");
    let attacker = open_keyring(&attacker_dir, KeyAlg::Es256);
    let attacker_file = key_files(attacker_dir.path()).remove(0);
    let attacker_target = dir.path().join("attacker-key.json");
    fs::rename(&attacker_file, &attacker_target).expect("stage attacker key");
    let attacker_kid = attacker.active().expect("active").kid().to_string();

    // Swap the victim key file for a symlink to the attacker's key, then reopen.
    fs::remove_file(&victim).expect("remove victim");
    std::os::unix::fs::symlink(&attacker_target, &victim).expect("plant symlink");

    let error = FileSignerKeyring::open(dir.path(), KeyAlg::Es256).expect_err("symlink refused");
    let message = error_message(&error);
    assert!(
        message.contains("symlink"),
        "error names the symlink: {message}"
    );
    assert!(
        message.contains(&victim.display().to_string()),
        "error names the victim file: {message}"
    );
    // Fail-closed: neither the victim nor the attacker's kid was adopted.
    assert!(
        !message.contains(&attacker_kid),
        "attacker kid not mentioned as adopted: {message}"
    );
    // The symlink is still a symlink (nothing was repaired or clobbered).
    let metadata = fs::symlink_metadata(&victim).expect("symlink_metadata");
    assert!(metadata.file_type().is_symlink(), "symlink left in place");
    assert_eq!(victim_kid.len(), 22, "sanity: kid is 22 base64url chars");
}

/// Acceptance case (b), second half: a keyring that was opened with a real key file, whose file
/// is then *replaced by a symlink to an attacker key*, is refused fail-closed on the next open —
/// the swap is detected, not trusted.
#[cfg(unix)]
#[test]
fn symlink_swap_after_open_is_refused_fail_closed() {
    let dir = TempDir::new().expect("tempdir");
    let keyring = open_keyring(&dir, KeyAlg::Es256);
    let kid = keyring.active().expect("active").kid().to_string();
    let path = dir.path().join(format!("{kid}.json"));
    assert!(path.is_file(), "real key file installed");

    // Attacker stages a valid key file and swaps the real one for a symlink to it.
    let attacker_dir = TempDir::new().expect("attacker tempdir");
    let attacker_kid = open_keyring(&attacker_dir, KeyAlg::Es256)
        .active()
        .expect("active")
        .kid()
        .to_string();
    let attacker_target = dir.path().join("attacker-key.json");
    fs::rename(key_files(attacker_dir.path()).remove(0), &attacker_target)
        .expect("stage attacker key");
    fs::rename(&path, dir.path().join(format!("{kid}.json.real"))).expect("swap out real file");
    std::os::unix::fs::symlink(&attacker_target, &path).expect("symlink swap");

    // A fresh open must refuse rather than follow the attacker's key...
    let error = FileSignerKeyring::open(dir.path(), KeyAlg::Es256).expect_err("swap refused");
    let message = error_message(&error);
    assert!(
        message.contains("symlink") && message.contains(&path.display().to_string()),
        "located error naming the swapped file: {message}"
    );

    // ...and the already-open keyring's next disk reconciliation fails closed the same way:
    // `retire_retiring` rebuilds the index from disk after rewriting, and the symlink is still
    // there — the attacker's kid is refused rather than adopted. (A `rotate` would legitimately
    // *repair* the path, because its rename is allowed to replace a destination it owns.)
    let reload_error = keyring
        .retire_retiring()
        .expect_err("disk reload refuses the symlink");
    let message = error_message(&reload_error);
    assert!(
        message.contains("symlink"),
        "disk reload refuses the symlink: {message}"
    );
    assert_ne!(attacker_kid, kid);
}

/// Acceptance case (c): two racing first-starts on one empty directory converge on a single key.
#[test]
fn racing_first_starts_converge_on_one_key() {
    let dir = TempDir::new().expect("tempdir");
    let dir_path = dir.path().to_path_buf();
    let handle_a = thread::spawn({
        let dir_path = dir_path.clone();
        move || FileSignerKeyring::open(&dir_path, KeyAlg::Es256).expect("racing open A")
    });
    let handle_b = thread::spawn(move || {
        FileSignerKeyring::open(&dir_path, KeyAlg::Es256).expect("racing open B")
    });
    let a = handle_a.join().expect("thread A");
    let b = handle_b.join().expect("thread B");

    assert_eq!(
        a.active().expect("active A").kid(),
        b.active().expect("active B").kid(),
        "both starts converge on the same kid"
    );
    let files = key_files(dir.path());
    assert_eq!(files.len(), 1, "exactly one key file on disk");
    assert_eq!(
        files[0]
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("stem"),
        a.active().expect("active A").kid(),
        "the single file is the converged key"
    );
    // Both keyrings can sign and verify with the shared key.
    let message = b"converged keyring".to_vec();
    let signature = a
        .active()
        .expect("active A")
        .sign(&message)
        .expect("sign A");
    assert!(b
        .active()
        .expect("active B")
        .verify(&message, &signature)
        .expect("verify B"));
}

/// Acceptance case (d): `rotate()` makes k2 active and k1 retiring, and both kids' JWK material
/// is published during the overlap.
#[test]
fn rotate_publishes_both_kids_during_overlap() {
    let dir = TempDir::new().expect("tempdir");
    let keyring = open_keyring(&dir, KeyAlg::Es256);
    let k1 = keyring.active().expect("active k1");
    let k1_kid = k1.kid().to_string();

    let k2 = keyring.rotate().expect("rotate");
    let k2_kid = k2.kid().to_string();
    assert_ne!(k1_kid, k2_kid, "rotation produces a fresh kid");
    assert_eq!(k2.status(), KeyStatus::Active);

    // Overlap: both kids published. Creation timestamps share a second, so the index order
    // is deterministic but arbitrary between the two kids; assert set-wise, then pin the
    // statuses per kid.
    let published = keyring.published().expect("published");
    let mut published_kids: Vec<&str> = published.iter().map(SigningKey::kid).collect();
    let mut expected_kids = vec![k1_kid.as_str(), k2_kid.as_str()];
    published_kids.sort_unstable();
    expected_kids.sort_unstable();
    assert_eq!(published_kids, expected_kids);
    for key in &published {
        if key.kid() == k1_kid.as_str() {
            assert_eq!(key.status(), KeyStatus::Retiring);
        } else {
            assert_eq!(key.status(), KeyStatus::Active);
        }
    }

    // Both kids' JWK material is in the JWKS during the overlap.
    let jwks = keyring.jwks().expect("jwks");
    assert_eq!(jwks.len(), 2, "both keys published");
    for kid in [k1_kid.as_str(), k2_kid.as_str()] {
        let entry = jwks
            .iter()
            .find(|entry| entry["kid"].as_str() == Some(kid))
            .unwrap_or_else(|| panic!("JWK publishes kid {kid}"));
        assert_eq!(entry["kid"].as_str(), Some(kid), "JWK publishes kid {kid}");
        assert_eq!(entry["alg"].as_str(), Some("ES256"));
        assert_eq!(entry["kty"].as_str(), Some("EC"));
        assert_eq!(entry["crv"].as_str(), Some("P-256"));
        assert_eq!(entry["use"].as_str(), Some("sig"));
        // x/y are 32-byte base64url coordinates (43 chars, unpadded).
        for param in ["x", "y"] {
            let value = entry[param].as_str().expect(param);
            assert_eq!(value.len(), 43, "JWK {param} is 32 bytes base64url");
        }
    }

    // Both keys still sign, and each verifies its own signature (k1 during the overlap).
    let message = b"overlap window".to_vec();
    for key in &published {
        let signature = key.sign(&message).expect("sign");
        assert_eq!(signature.len(), 64, "ES256 compact signature is 64 bytes");
        assert!(
            key.verify(&message, &signature).expect("verify"),
            "self-verify"
        );
    }
    let k1_sig = published[0].sign(&message).expect("sign k1");
    assert!(
        !published[1]
            .verify(&message, &k1_sig)
            .expect("cross-verify"),
        "k2 does not accept k1's signature"
    );

    // The overlap survives a restart: statuses are persisted on disk.
    let reopened = open_keyring(&dir, KeyAlg::Es256);
    let published_after_restart = reopened.published().expect("published after restart");
    let mut published_kids: Vec<&str> = published_after_restart
        .iter()
        .map(SigningKey::kid)
        .collect();
    let mut expected_kids = vec![k1_kid.as_str(), k2_kid.as_str()];
    published_kids.sort_unstable();
    expected_kids.sort_unstable();
    assert_eq!(published_kids, expected_kids);
}

/// Acceptance case (e): after the overlap ends, the retired kid is absent from the JWKS output
/// (but its file remains on disk for audit).
#[test]
fn retired_kid_is_absent_from_jwks_after_overlap() {
    let dir = TempDir::new().expect("tempdir");
    let keyring = open_keyring(&dir, KeyAlg::Es256);
    let k1_kid = keyring.active().expect("active k1").kid().to_string();
    let k2 = keyring.rotate().expect("rotate");
    let k2_kid = k2.kid().to_string();
    assert_eq!(
        keyring.jwks().expect("jwks").len(),
        2,
        "overlap publishes both"
    );

    let retired = keyring.retire_retiring().expect("retire");
    assert_eq!(retired, vec![k1_kid.as_str()], "k1 is the retired kid");

    // The retired kid is gone from the JWKS and from `published`; the file stays for audit.
    let jwks = keyring.jwks().expect("jwks");
    assert_eq!(jwks.len(), 1, "only the active key is published");
    assert_eq!(jwks[0]["kid"].as_str(), Some(k2_kid.as_str()));
    let published = keyring.published().expect("published");
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].status(), KeyStatus::Active);

    let audit_file = dir.path().join(format!("{k1_kid}.json"));
    assert!(audit_file.is_file(), "retired key file kept for audit");
    #[cfg(unix)]
    {
        let metadata = fs::symlink_metadata(&audit_file).expect("symlink_metadata");
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "status rewrite kept mode 0600");
    }

    // And the retirement survives a restart.
    let reopened = open_keyring(&dir, KeyAlg::Es256);
    let jwks = reopened.jwks().expect("jwks after restart");
    assert_eq!(jwks.len(), 1, "retired kid absent after restart");
    assert_eq!(jwks[0]["kid"].as_str(), Some(k2_kid.as_str()));
    let published_after_restart = reopened.published().expect("published after restart");
    let published_kids: Vec<&str> = published_after_restart
        .iter()
        .map(SigningKey::kid)
        .collect();
    assert_eq!(published_kids, vec![k2_kid.as_str()]);
    // The retired key is still verifiable material on disk (kept, not deleted).
    let document: serde_json::Value =
        serde_json::from_slice(&fs::read(&audit_file).expect("read audit file")).expect("json");
    assert_eq!(document["status"].as_str(), Some("retired"));
    assert_eq!(document["kid"].as_str(), Some(k1_kid.as_str()));
}

/// Acceptance case (f): the fail-closed length check — an oversized file and a truncated secret
/// file are located errors, never silently different keys.
#[test]
fn length_check_is_fail_closed() {
    // Oversized: a 17 KiB file is refused before parsing.
    let dir = TempDir::new().expect("tempdir");
    let oversized = dir.path().join("oversized.json");
    fs::write(&oversized, vec![b'A'; 17 * 1024]).expect("write oversized");
    #[cfg(unix)]
    fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let error = FileSignerKeyring::open(dir.path(), KeyAlg::Es256).expect_err("oversized refused");
    let message = error_message(&error);
    assert!(
        matches!(error, KeyringError::Corrupt(_)),
        "oversized file is a Corrupt error: {error:?}"
    );
    assert!(
        message.contains("exceeds the maximum")
            && message.contains(&oversized.display().to_string()),
        "located oversized error: {message}"
    );

    // Truncated: a real key file whose PKCS#8 secret was cut short is refused with the file
    // named, instead of decoding to a silently different (or empty) key.
    let dir = TempDir::new().expect("tempdir");
    let keyring = open_keyring(&dir, KeyAlg::Es256);
    let kid = keyring.active().expect("active").kid().to_string();
    let path = dir.path().join(format!("{kid}.json"));
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read key file")).expect("json");
    let secret = document["private_key"]
        .as_str()
        .expect("private_key")
        .to_string();
    // Cut the base64url secret in half: still plausible base64, but the PKCS#8 document it
    // decodes to is truncated.
    document["private_key"] = serde_json::Value::from(&secret[..secret.len() / 2]);
    fs::write(
        &path,
        serde_json::to_vec_pretty(&document).expect("rewrite"),
    )
    .expect("write");
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

    let error = FileSignerKeyring::open(dir.path(), KeyAlg::Es256).expect_err("truncated refused");
    let message = error_message(&error);
    assert!(
        matches!(error, KeyringError::Corrupt(_)),
        "truncated file is a Corrupt error: {error:?}"
    );
    assert!(
        message.contains(&path.display().to_string()),
        "located truncated error: {message}"
    );

    // An empty file is an unusable leftover: treated as absent, so the next start repairs it.
    // The empty file's kid is unrecoverable, so the repair installs a fresh key beside it and
    // the empty file itself stays ignored on every later read.
    fs::write(&path, b"").expect("empty the file");
    let repaired = open_keyring(&dir, KeyAlg::Es256);
    let repaired_kid = repaired
        .active()
        .expect("active after repair")
        .kid()
        .to_string();
    assert_eq!(repaired_kid.len(), 22, "the repair installs a fresh key");
    assert_ne!(repaired_kid, kid, "the empty file's kid was unrecoverable");
    let message = b"repaired keyring".to_vec();
    let signature = repaired
        .active()
        .expect("active")
        .sign(&message)
        .expect("sign");
    assert!(
        repaired
            .active()
            .expect("active")
            .verify(&message, &signature)
            .expect("verify"),
        "the repaired keyring signs and verifies"
    );
    assert_eq!(
        repaired.published().expect("published").len(),
        1,
        "the empty leftover is still ignored on read"
    );
    let files = key_files(dir.path());
    assert_eq!(files.len(), 2, "the empty leftover plus the fresh key");
}

/// RS256 parity: an RSA keyring rotates, signs/verifies, and publishes a well-formed JWK.
#[test]
fn rs256_keyring_rotates_and_signs() {
    let dir = TempDir::new().expect("tempdir");
    let keyring = open_keyring(&dir, KeyAlg::Rs256);
    let k1_kid = keyring.active().expect("active k1").kid().to_string();
    let k2 = keyring.rotate().expect("rotate");
    let k2_kid = k2.kid().to_string();
    assert_ne!(k1_kid, k2_kid);

    let jwks = keyring.jwks().expect("jwks");
    assert_eq!(jwks.len(), 2);
    let entry = jwks
        .iter()
        .find(|entry| entry["kid"].as_str() == Some(k2_kid.as_str()))
        .expect("k2's JWK is published");
    assert_eq!(entry["kty"].as_str(), Some("RSA"));
    assert_eq!(entry["alg"].as_str(), Some("RS256"));
    assert_eq!(
        entry["e"].as_str(),
        Some("AQAB"),
        "exponent 65537 base64url"
    );
    let n = entry["n"].as_str().expect("n");
    // A 2048-bit modulus is 256 octets (the top bit is always set), which is 340-342
    // unpadded base64url characters.
    assert!(
        (340..=342).contains(&n.len()),
        "RSA-2048 modulus is 255-256 bytes (340-342 base64url chars), got {}",
        n.len()
    );

    // Sign and verify with both the active and the retiring key.
    let message = b"rs256 overlap".to_vec();
    for key in keyring.published().expect("published") {
        let signature = key.sign(&message).expect("sign");
        assert_eq!(signature.len(), 256, "RSA-2048 signature is 256 bytes");
        assert!(
            key.verify(&message, &signature).expect("verify"),
            "self-verify"
        );
        // A wrong-length signature is a located error, not a panic.
        let truncated = &signature[..128];
        assert!(matches!(
            key.verify(&message, truncated),
            Err(KeyringError::Crypto(_))
        ));
    }

    // A tampered message fails verification (returns false, not an error).
    let signature = keyring
        .active()
        .expect("active")
        .sign(&message)
        .expect("sign");
    assert!(!keyring
        .active()
        .expect("active")
        .verify(b"rs256 overlap!", &signature)
        .expect("verify tampered"));

    // Retirement ends the overlap for RS256 too.
    keyring.retire_retiring().expect("retire");
    let jwks = keyring.jwks().expect("jwks");
    assert_eq!(jwks.len(), 1);
    assert_eq!(jwks[0]["kid"].as_str(), Some(k2_kid.as_str()));
}

/// A wrong kid inside the document (mis-placed file) is refused with the file named.
#[test]
fn kid_mismatch_is_refused() {
    let dir = TempDir::new().expect("tempdir");
    let keyring = open_keyring(&dir, KeyAlg::Es256);
    let kid = keyring.active().expect("active").kid().to_string();
    let path = dir.path().join(format!("{kid}.json"));
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
    document["kid"] = serde_json::Value::from("ZmFrZS1raWQtem9uZS0yMmNoYXJz");
    fs::write(
        &path,
        serde_json::to_vec_pretty(&document).expect("serialize"),
    )
    .expect("write");
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

    let error = FileSignerKeyring::open(dir.path(), KeyAlg::Es256).expect_err("mismatch refused");
    let message = error_message(&error);
    assert!(
        message.contains(&path.display().to_string()) && message.contains("file name"),
        "located kid-mismatch error: {message}"
    );
}

/// The keyring exposes its location and rejects an unknown kid lookup path cleanly (documented
/// behavior of the trait surface used by the gateway).
#[test]
fn location_and_error_surface() {
    let dir = TempDir::new().expect("tempdir");
    let keyring = open_keyring(&dir, KeyAlg::Es256);
    assert_eq!(keyring.location(), dir.path().display().to_string());
    assert_eq!(keyring.dir(), dir.path());

    // An empty-file leftover inside a keyring with a real key is ignored on read (absent), and
    // the keyring still reports its active key.
    let stray = dir.path().join("stray.json");
    fs::write(&stray, b"").expect("empty stray");
    #[cfg(unix)]
    fs::set_permissions(&stray, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let reopened = open_keyring(&dir, KeyAlg::Es256);
    assert_eq!(reopened.published().expect("published").len(), 1);
    fs::remove_file(&stray).expect("remove stray");

    // Sanity: `Arc` sharing keeps the keyring `Send + Sync` (callers wrap it in async runtimes).
    let shared: Arc<dyn SignerKeyring> = Arc::new(reopened);
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let shared = Arc::clone(&shared);
            thread::spawn(move || {
                shared
                    .active()
                    .expect("active from thread")
                    .kid()
                    .to_string()
            })
        })
        .collect();
    let kids: Vec<String> = handles
        .into_iter()
        .map(|handle| handle.join().expect("join"))
        .collect();
    assert_eq!(kids[0], kids[1]);
}
