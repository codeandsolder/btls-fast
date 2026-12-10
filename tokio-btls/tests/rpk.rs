#![cfg(feature = "rpk")]

/* BoringSSL implements RFC 7250 handshakes. Our rpk.patch restores the
 * two-step credential APIs used by btls, so exercise those shims end to end.
 * https://datatracker.ietf.org/doc/html/rfc7250 */

use btls::pkey::{KeyAlgorithm, PKey};
use btls::ssl::{
    CertificateType, Error as SslError, Ssl, SslAcceptor, SslAlert, SslConnector, SslCredential,
    SslMethod, SslVerifyError, SslVerifyMode,
};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_btls::SslStream;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const UNVERIFIED: u8 = 0;
const ACCEPTED: u8 = 1;
const REJECTED: u8 = 2;
const REPEATED: u8 = 3;

async fn create_server() -> Result<(TcpListener, SocketAddr), BoxError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    Ok((listener, addr))
}

async fn accept(listener: TcpListener) -> Result<SslStream<TcpStream>, BoxError> {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    let private_key = PKey::private_key_from_pem(&std::fs::read("tests/key.pem")?)?;
    let spki = std::fs::read("tests/pubkey.der")?;
    {
        let mut cred = SslCredential::new_raw_public_key()?;
        cred.set_private_key(&private_key)?;
        cred.set_spki_bytes(Some(&spki))?;
        let credential = cred.build()?;
        acceptor.add_credential(&credential)?;
    }

    let acceptor = acceptor.build();
    let ssl = Ssl::new(acceptor.context())?;
    let (stream, _) = listener.accept().await?;
    let mut stream = SslStream::new(ssl, stream)?;
    Pin::new(&mut stream).accept().await?;
    Ok(stream)
}

async fn connect(
    addr: SocketAddr,
    spki_path: &str,
    verification: &Arc<AtomicU8>,
) -> Result<SslStream<TcpStream>, BoxError> {
    let mut connector = SslConnector::builder(SslMethod::tls())?;
    let spki = PKey::public_key_from_der(&std::fs::read(spki_path)?, &[KeyAlgorithm::Rsa])?;
    let verification = Arc::clone(verification);

    connector.set_server_certificate_types(&[CertificateType::RAW_PUBLIC_KEY])?;
    connector.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        let public_key = ssl
            .peer_pubkey()
            .ok_or(SslVerifyError::Invalid(SslAlert::CERTIFICATE_UNKNOWN))?;
        let state = if public_key.public_eq(&spki) {
            ACCEPTED
        } else {
            REJECTED
        };
        if verification
            .compare_exchange(UNVERIFIED, state, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            verification.store(REPEATED, Ordering::Relaxed);
            return Err(SslVerifyError::Invalid(SslAlert::INTERNAL_ERROR));
        }
        if state == REJECTED {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        }
        Ok(())
    })?;

    let ssl = connector.build().configure()?.into_ssl("localhost")?;
    let stream = TcpStream::connect(addr).await?;
    let mut stream = SslStream::new(ssl, stream)?;
    Pin::new(&mut stream).connect().await?;
    Ok(stream)
}

#[tokio::test]
async fn server_rpk() -> Result<(), BoxError> {
    let (listener, addr) = create_server().await?;
    let verification = Arc::new(AtomicU8::new(UNVERIFIED));

    let server = async {
        let mut stream = accept(listener).await?;
        let mut buf = [0; 4];
        stream.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"asdf");
        stream.write_all(b"jkl;").await?;
        stream.shutdown().await?;
        Ok::<_, BoxError>(())
    };

    let client = async {
        let mut stream = connect(addr, "tests/pubkey.der", &verification).await?;
        assert_eq!(verification.load(Ordering::Relaxed), ACCEPTED);
        stream.write_all(b"asdf").await?;
        let mut buf = vec![];
        stream.read_to_end(&mut buf).await?;
        assert_eq!(buf, b"jkl;");
        Ok::<_, BoxError>(())
    };

    tokio::try_join!(server, client)?;
    Ok(())
}

#[tokio::test]
async fn client_rpk_unknown_cert() -> Result<(), BoxError> {
    let (listener, addr) = create_server().await?;
    let verification = Arc::new(AtomicU8::new(UNVERIFIED));

    let server = async {
        let Err(error) = accept(listener).await else {
            return Err("server accepted an untrusted raw public key".into());
        };
        if !error.is::<SslError>() {
            return Err(error);
        }
        Ok::<_, BoxError>(())
    };

    let client = async {
        let Err(error) = connect(addr, "tests/pubkey2.der", &verification).await else {
            return Err("client accepted an untrusted raw public key".into());
        };
        if !error.is::<SslError>() {
            return Err(error);
        }
        assert_eq!(verification.load(Ordering::Relaxed), REJECTED);
        // Smoke test for https://github.com/cloudflare/boring/issues/140.
        let _ = error.to_string();
        Ok::<_, BoxError>(())
    };

    tokio::try_join!(server, client)?;
    Ok(())
}
