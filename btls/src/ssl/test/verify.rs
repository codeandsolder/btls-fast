use super::server::Server;
use crate::hash::MessageDigest;
use crate::ssl::{SslFiletype, SslOptions, SslVerifyMode, SslVersion};
use crate::x509::X509;
use crate::x509::store::X509StoreBuilder;
use hex;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn untrusted() {
    let mut server = Server::builder();
    server.should_error();
    let server = server.build();

    let mut client = server.client();
    client.ctx().set_verify_mode(SslVerifyMode::PEER).unwrap();

    client.connect_err();
}

#[test]
fn trusted() {
    let server = Server::builder().build();
    let client = server.client_with_root_ca();

    client.connect();
}

#[test]
fn trusted_with_set_cert() {
    let server = Server::builder().build();

    let mut store = X509StoreBuilder::new().unwrap();
    let x509 = X509::from_pem(super::ROOT_CERT).unwrap();
    store.add_cert(&x509).unwrap();

    let mut client = server.client();
    client.ctx().set_verify_mode(SslVerifyMode::PEER).unwrap();
    client.ctx().set_verify_cert_store(&store.build()).unwrap();

    client.connect();
}

#[test]
fn untrusted_callback_override_ok() {
    let server = Server::builder().build();

    let mut client = server.client();
    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, x509| {
            assert!(x509.current_cert().is_some());
            assert!(x509.verify_result().is_err());

            true
        })
        .unwrap();

    client.connect();
}

#[test]
fn untrusted_callback_override_bad() {
    let mut server = Server::builder();
    server.should_error();
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, _| false)
        .unwrap();

    client.connect_err();
}

#[test]
fn trusted_callback_override_ok() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();

    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, x509| {
            assert!(x509.current_cert().is_some());
            assert_eq!(x509.verify_result(), Ok(()));

            true
        })
        .unwrap();

    client.connect();
}

#[test]
fn trusted_callback_override_bad() {
    let mut server = Server::builder();

    server.should_error();

    let server = server.build();
    let mut client = server.client_with_root_ca();

    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, _| false)
        .unwrap();

    client.connect_err();
}

#[test]
fn callback() {
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);

    let server = Server::builder().build();

    let mut client = server.client();
    let expected = super::TEST_CERT_DIGEST;
    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, move |_, x509| {
            CALLED_BACK.store(true, Ordering::SeqCst);
            let cert = x509.current_cert().unwrap();
            let digest = cert.digest(MessageDigest::sha1()).unwrap();
            assert_eq!(hex::encode(digest), expected);
            true
        })
        .unwrap();

    client.connect();
    assert!(CALLED_BACK.load(Ordering::SeqCst));
}

#[test]
fn ssl_callback() {
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);

    let server = Server::builder().build();

    let mut client = server.client().build().builder();
    let expected = super::TEST_CERT_DIGEST;
    client
        .ssl()
        .set_verify_callback(SslVerifyMode::PEER, move |_, x509| {
            CALLED_BACK.store(true, Ordering::SeqCst);
            let cert = x509.current_cert().unwrap();
            let digest = cert.digest(MessageDigest::sha1()).unwrap();
            assert_eq!(hex::encode(digest), expected);
            true
        })
        .unwrap();

    client.connect();
    assert!(CALLED_BACK.load(Ordering::SeqCst));
}

#[test]
fn mode_changes_preserve_verifier_and_explicit_clear_removes_it() {
    use std::sync::Arc;
    let mut server = Server::builder();
    server.expected_connections_count(4);
    server.should_error_when(|attempt| attempt == 1 || attempt == 3);
    let server = server.build();
    let old = Arc::new(());
    let captured = Arc::clone(&old);
    let mut client = server.client();
    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, move |_, _| {
            // Retain the captured Arc until this callback is dropped.
            std::hint::black_box(&captured);
            true
        })
        .unwrap();
    assert_eq!(Arc::strong_count(&old), 2);
    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, _| true)
        .unwrap();
    assert_eq!(Arc::strong_count(&old), 1);
    client.ctx().set_verify_mode(SslVerifyMode::NONE).unwrap();
    client.ctx().set_verify_mode(SslVerifyMode::PEER).unwrap();
    let client = client.build();
    client.builder().connect();
    let mut cleared = client.builder();
    cleared
        .ssl()
        .clear_verify_callback(SslVerifyMode::PEER)
        .unwrap();
    cleared.connect_err();
    let mut overridden = client.builder();
    let captured = Arc::clone(&old);
    overridden
        .ssl()
        .set_verify_callback(SslVerifyMode::PEER, move |_, _| {
            // Retain the captured Arc until this callback is dropped.
            std::hint::black_box(&captured);
            false
        })
        .unwrap();
    assert_eq!(Arc::strong_count(&old), 2);
    overridden
        .ssl()
        .set_verify_callback(SslVerifyMode::PEER, |_, _| true)
        .unwrap();
    assert_eq!(Arc::strong_count(&old), 1);
    overridden
        .ssl()
        .set_verify_mode(SslVerifyMode::NONE)
        .unwrap();
    overridden
        .ssl()
        .set_verify_mode(SslVerifyMode::PEER)
        .unwrap();
    overridden.connect();
    let mut cleared = server.client();
    cleared
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, _| true)
        .unwrap();
    cleared
        .ctx()
        .clear_verify_callback(SslVerifyMode::PEER)
        .unwrap();
    cleared.connect_err();
}

/// Verifies that an RSA leaf certificate whose keyUsage extension lacks the
/// bit required by the negotiated cipher suite is rejected when `BoringSSL`
/// enforces RSA keyUsage and accepted when enforcement is relaxed.
///
/// The test certificates live in `btls/test/rsa-key-usage-relaxed*.pem` and
/// were generated by `btls/test/generate-rsa-key-usage-relaxed-certs.sh`.
/// That script creates a leaf cert with `keyUsage = keyEncipherment` only (no
/// `digitalSignature`). Pinning the handshake to TLS 1.2 +
/// `ECDHE-RSA-AES128-GCM-SHA256` makes the required bit `digitalSignature`, so
/// the connection fails with `KEY_USAGE_BIT_INCORRECT` unless the
/// `relax-cert-validation` feature is enabled.
#[test]
fn rsa_key_usage_mismatch() {
    const CIPHER: &str = "ECDHE-RSA-AES128-GCM-SHA256";

    let mut server = Server::builder();
    server
        .ctx()
        .set_certificate_chain_file("test/rsa-key-usage-relaxed.pem")
        .unwrap();
    server
        .ctx()
        .set_private_key_file("test/rsa-key-usage-relaxed-key.pem", SslFiletype::PEM)
        .unwrap();
    server.ctx().set_options(SslOptions::NO_TLSV1_3);
    server.ctx().set_cipher_list(CIPHER).unwrap();
    server
        .ctx()
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    server
        .ctx()
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();

    let configure_client = |server: &Server| {
        let mut client = server.client();
        client.ctx().set_verify_mode(SslVerifyMode::PEER).unwrap();
        client
            .ctx()
            .set_ca_file("test/rsa-key-usage-relaxed-ca.pem")
            .unwrap();
        client.ctx().set_options(SslOptions::NO_TLSV1_3);
        client.ctx().set_cipher_list(CIPHER).unwrap();
        client
            .ctx()
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        client
            .ctx()
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        client
    };

    if cfg!(feature = "relax-cert-validation") {
        let server = server.build();
        configure_client(&server).connect();
    } else {
        server.should_error();
        let server = server.build();
        configure_client(&server).connect_err();
    }
}
