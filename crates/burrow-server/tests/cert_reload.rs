//! TLS material reload: new connections get the new certificate, open ones
//! keep working, and a bad replacement leaves the current one serving.

mod common;

use burrow_server::hickory_proto::op::ResponseCode;
use burrow_server::{CertStore, MAX_TLS_FILE, ReloadOutcome};
use common::*;

/// The certificate a new DoT and a new DoH connection are served.
async fn served(h: &Harness, roots: &[&TestCert]) -> Vec<u8> {
    let dot = connect_tls(h.dot, client_config(roots, &[b"dot"])).await;
    let doh = connect_tls(h.doh, client_config(roots, &[b"h2"])).await;
    let (a, b) = (peer_cert(&dot), peer_cert(&doh));
    assert_eq!(a, b, "DoT and DoH swap together");
    a.to_vec()
}

#[tokio::test]
async fn reload_swaps_for_new_connections_only_and_keeps_old_on_failure() {
    let (a, b, c) = (test_cert(), test_cert(), test_cert());
    let roots = [&a, &b, &c];
    let h = start(&a, "127.0.0.0/8", None).await;
    let dir = &h.dir;

    // Cert A served; open a connection on it.
    assert_eq!(served(&h, &roots).await, a.der.to_vec());
    let mut old = connect_tls(h.dot, client_config(&roots, &[b"dot"])).await;
    assert_eq!(peer_cert(&old), a.der);
    assert_eq!(h.certs.reload_if_changed(), ReloadOutcome::Unchanged);

    // Replace with B: new connections see B, the open one keeps working on A.
    dir.write(&b);
    assert_eq!(h.certs.reload_if_changed(), ReloadOutcome::Reloaded);
    assert_eq!(served(&h, &roots).await, b.der.to_vec());
    let r = dot_query(&mut old, "a.example.", 11).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(peer_cert(&old), a.der);
    assert_eq!(h.certs.reload_if_changed(), ReloadOutcome::Unchanged);

    // Garbage certificate: Failed once, then Unchanged until it changes;
    // B keeps serving.
    write(&dir.cert(), b"-----BEGIN CERTIFICATE-----\nnot base64!\n");
    assert!(matches!(
        h.certs.reload_if_changed(),
        ReloadOutcome::Failed(_)
    ));
    assert_eq!(h.certs.reload_if_changed(), ReloadOutcome::Unchanged);
    assert_eq!(served(&h, &roots).await, b.der.to_vec());

    // A file with no PEM in it at all.
    write(&dir.cert(), b"hello");
    assert!(matches!(
        h.certs.reload_if_changed(),
        ReloadOutcome::Failed(_)
    ));
    assert_eq!(served(&h, &roots).await, b.der.to_vec());

    // C's certificate with B's key: mismatch.
    write(&dir.cert(), c.cert_pem.as_bytes());
    match h.certs.reload_if_changed() {
        ReloadOutcome::Failed(e) => assert!(e.to_string().contains("do not match"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(served(&h, &roots).await, b.der.to_vec());

    // The key catches up (a non-atomic replacement): C now loads.
    write(&dir.key(), c.key_pem.as_bytes());
    assert_eq!(h.certs.reload_if_changed(), ReloadOutcome::Reloaded);
    assert_eq!(served(&h, &roots).await, c.der.to_vec());

    // Missing key file: Failed, C keeps serving.
    std::fs::remove_file(dir.key()).unwrap();
    assert!(matches!(
        h.certs.reload_if_changed(),
        ReloadOutcome::Failed(_)
    ));
    assert_eq!(served(&h, &roots).await, c.der.to_vec());

    // Restoring the same contents is not a reload.
    write(&dir.key(), c.key_pem.as_bytes());
    assert_eq!(h.certs.reload_if_changed(), ReloadOutcome::Unchanged);
}

#[tokio::test]
async fn oversized_file_is_rejected() {
    let (a, b) = (test_cert(), test_cert());
    let h = start(&a, "127.0.0.0/8", None).await;
    // B's certificate followed by padding past the cap.
    let mut big = b.cert_pem.clone().into_bytes();
    big.resize(usize::try_from(MAX_TLS_FILE).unwrap() + 1, b'\n');
    write(&h.dir.cert(), &big);
    write(&h.dir.key(), b.key_pem.as_bytes());
    match h.certs.reload_if_changed() {
        ReloadOutcome::Failed(e) => assert!(e.to_string().contains("larger than"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(served(&h, &[&a, &b]).await, a.der.to_vec());
}

#[test]
fn load_rejects_bad_material() {
    let (a, b) = (test_cert(), test_cert());
    let dir = TempDir::new("load");
    write(&dir.cert(), a.cert_pem.as_bytes());
    write(&dir.key(), b.key_pem.as_bytes());
    let e = CertStore::load(dir.cert(), dir.key()).unwrap_err();
    assert!(e.to_string().contains("do not match"), "{e}");

    write(&dir.key(), a.key_pem.as_bytes());
    let store = CertStore::load(dir.cert(), dir.key()).unwrap();
    let configs = store.current();
    assert_eq!(configs.dot().alpn_protocols, [b"dot".to_vec()]);
    assert_eq!(
        configs.doh().alpn_protocols,
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );

    assert!(CertStore::load(dir.0.join("missing.pem"), dir.key()).is_err());
}
