#![cfg(feature = "rpk")]

// BoringSSL implements RFC 7250 handshakes. Our rpk.patch restores the
// two-step credential APIs used by btls, so exercise those shims end to end.
// https://datatracker.ietf.org/doc/html/rfc7250

use btls::pkey::{KeyAlgorithm, PKey};
use btls::ssl::{
    CertificateType, Error as SslError, Ssl, SslAcceptor, SslAlert, SslConnector, SslCredential,
    SslMethod, SslVerifyError, SslVerifyMode,
};
use futures::future;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::OnceLock;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_btls::SslStream;

fn create_server() -> (
    impl Future<Output = Result<SslStream<TcpStream>, SslError>>,
    SocketAddr,
) {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback listener");

    listener
        .set_nonblocking(true)
        .expect("configure nonblocking listener");

    let listener = TcpListener::from_std(listener).expect("register listener with Tokio");
    let addr = listener.local_addr().expect("read bound address");

    let server = async move {
        let mut acceptor =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("create TLS acceptor");
        let private_key = PKey::private_key_from_pem(
            &std::fs::read("tests/key.pem").expect("read fixture private key"),
        )
        .expect("parse fixture private key");
        let spki = std::fs::read("tests/pubkey.der").expect("read fixture public key");

        let mut cred =
            SslCredential::new_raw_public_key().expect("create raw public key credential");
        cred.set_private_key(&private_key)
            .expect("set credential private key");
        cred.set_spki_bytes(Some(&spki))
            .expect("set credential public key");
        acceptor
            .add_credential(&cred.build().expect("build credential"))
            .expect("add credential to acceptor");

        let acceptor = acceptor.build();

        let ssl = Ssl::new(acceptor.context()).expect("create server TLS session");
        let stream = listener
            .accept()
            .await
            .expect("accept loopback connection")
            .0;
        let mut stream = SslStream::new(ssl, stream).expect("wrap server socket");

        Pin::new(&mut stream).accept().await?;
        Ok(stream)
    };

    (server, addr)
}

async fn connect(
    addr: SocketAddr,
    spki_path: &str,
    is_ok_cell: &Arc<OnceLock<bool>>,
) -> Result<SslStream<TcpStream>, SslError> {
    let mut connector = SslConnector::builder(SslMethod::tls()).expect("create TLS connector");
    let spki = PKey::public_key_from_der(
        &std::fs::read(spki_path).expect("read peer public key fixture"),
        &[KeyAlgorithm::Rsa],
    )
    .expect("parse peer public key fixture");
    let is_ok_cell = Arc::clone(is_ok_cell);

    connector
        .set_server_certificate_types(&[CertificateType::RAW_PUBLIC_KEY])
        .expect("enable raw public key certificates");

    connector
        .set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            let public_key = ssl
                .peer_pubkey()
                .ok_or(SslVerifyError::Invalid(SslAlert::CERTIFICATE_UNKNOWN))?;

            let is_ok = public_key.public_eq(&spki);

            is_ok_cell
                .set(is_ok)
                .expect("verify callback records exactly one result");

            if !is_ok {
                return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
            }

            Ok(())
        })
        .expect("install custom verifier");

    let config = connector
        .build()
        .configure()
        .expect("configure TLS connector");

    let ssl = config
        .into_ssl("localhost")
        .expect("create client TLS session");
    let stream = TcpStream::connect(&addr)
        .await
        .expect("connect loopback socket");
    let mut stream = SslStream::new(ssl, stream).expect("wrap client socket");

    Pin::new(&mut stream).connect().await?;
    Ok(stream)
}

#[tokio::test]
async fn server_rpk() {
    let (stream, addr) = create_server();

    let server = async {
        let mut stream = stream.await.expect("complete server handshake");
        let mut buf = [0; 4];
        stream
            .read_exact(&mut buf)
            .await
            .expect("read client payload");
        assert_eq!(&buf, b"asdf");

        stream
            .write_all(b"jkl;")
            .await
            .expect("write server payload");

        future::poll_fn(|ctx| Pin::new(&mut stream).poll_shutdown(ctx))
            .await
            .expect("send server shutdown");
    };

    let client = async {
        let is_ok_cell = Arc::new(OnceLock::new());
        let mut stream = connect(addr, "tests/pubkey.der", &is_ok_cell)
            .await
            .expect("complete client handshake");

        assert!(is_ok_cell.get().expect("verifier recorded success"));

        stream
            .write_all(b"asdf")
            .await
            .expect("write client payload");

        let mut buf = vec![];
        stream
            .read_to_end(&mut buf)
            .await
            .expect("read server payload");
        assert_eq!(buf, b"jkl;");
    };

    future::join(server, client).await;
}

#[tokio::test]
async fn client_rpk_unknown_cert() {
    let (stream, addr) = create_server();

    let server = async {
        assert!(stream.await.is_err());
    };

    let client = async {
        let is_ok_cell = Arc::new(OnceLock::new());
        let err = connect(addr, "tests/pubkey2.der", &is_ok_cell)
            .await
            .unwrap_err();

        assert!(!is_ok_cell.get().expect("verifier recorded rejection"));

        // NOTE: smoke test for https://github.com/cloudflare/boring/issues/140
        let _ = err.to_string();
    };

    future::join(server, client).await;
}
