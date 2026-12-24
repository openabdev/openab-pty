//! Dedicated single-test integration binary verifying that `ToolsHub`
//! `tracing` output emits credential fingerprints only — never plaintext
//! secrets or raw verifier digests.
//!
//! Kept in its own test binary so `tracing::subscriber::set_global_default`
//! runs with zero parallel callsite-interest cache races.

use std::sync::Arc;
use std::time::Duration;

use openab_pty::audit::AuditLogger;
use openab_pty::close_code;
use openab_pty::containment::SecretBytes;
use openab_pty::tools::ToolsHub;
use openab_pty::{ComputerId, SessionName};
use parking_lot::Mutex;

#[derive(Clone)]
struct TracingBufWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for TracingBufWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn tools_attach_tracing_logs_emit_fingerprint_only_never_plaintext_or_verifier_hex() {
    let tracing_buf = Arc::new(Mutex::new(Vec::new()));
    let writer = TracingBufWriter(tracing_buf.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .expect("single-test binary must own the global tracing subscriber");

    let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
    let s = SessionName::parse("log-check").expect("valid session name");
    let c = ComputerId::parse("default").expect("valid computer id");
    let minted = hub.mint(&s, &c).unwrap();
    let secret = String::from_utf8(minted.plaintext.as_bytes().to_vec()).unwrap();
    let verifier_hex = minted
        .verifier
        .strip_prefix("sha256:")
        .expect("sha256 prefix")
        .to_owned();

    let mut wrong = secret.as_bytes().to_vec();
    wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
    let mut presented_wrong = SecretBytes::new(wrong);
    assert!(hub
        .verify(&s, &c, &mut presented_wrong, "127.0.0.1")
        .is_err());

    let mut presented_ok = SecretBytes::new(secret.as_bytes().to_vec());
    hub.verify(&s, &c, &mut presented_ok, "127.0.0.1").unwrap();
    assert!(hub.revoke(&s, &c, close_code::TOOLS_REVOKED));

    let tracing_logs = String::from_utf8(tracing_buf.lock().clone()).unwrap();
    assert!(
        tracing_logs.contains("ToolsGrantMinted"),
        "missing mint event in tracing logs: {tracing_logs}"
    );
    assert!(
        tracing_logs.contains("ToolsAuthFailure"),
        "missing auth failure event in tracing logs: {tracing_logs}"
    );
    assert!(
        tracing_logs.contains("ToolsGrantRevoked"),
        "missing revoke event in tracing logs: {tracing_logs}"
    );
    assert!(
        tracing_logs.contains("credential_fingerprint"),
        "missing fingerprint in tracing logs: {tracing_logs}"
    );
    assert!(
        !tracing_logs.contains(&secret),
        "plaintext secret leaked into tracing logs: {tracing_logs}"
    );
    assert!(
        !tracing_logs.contains(&verifier_hex),
        "raw verifier digest leaked into tracing logs: {tracing_logs}"
    );
}
