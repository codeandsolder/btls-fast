use super::KEY;
use super::server::{Builder, Server};
use crate::hash::MessageDigest;
use crate::pkey::PKey;
use crate::rsa::Padding;
use crate::sign::{RsaPssSaltlen, Signer};
use crate::ssl::{
    ErrorCode, HandshakeError, PrivateKeyMethod, PrivateKeyMethodError, SslRef,
    SslSignatureAlgorithm,
};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

type Sign = dyn Fn(&mut SslRef, &[u8], SslSignatureAlgorithm, &mut [u8]) -> Result<usize, PrivateKeyMethodError>
    + Send
    + Sync;
type Decrypt =
    dyn Fn(&mut SslRef, &[u8], &mut [u8]) -> Result<usize, PrivateKeyMethodError> + Send + Sync;
type Complete =
    dyn Fn(&mut SslRef, &mut [u8]) -> Result<usize, PrivateKeyMethodError> + Send + Sync;

pub(super) struct Method {
    sign: Box<Sign>,
    decrypt: Box<Decrypt>,
    complete: Box<Complete>,
}

impl Method {
    pub(super) fn new() -> Self {
        Self {
            sign: Box::new(|_, _, _, _| unreachable!("called sign")),
            decrypt: Box::new(|_, _, _| unreachable!("called decrypt")),
            complete: Box::new(|_, _| unreachable!("called complete")),
        }
    }

    pub(super) fn sign(
        mut self,
        sign: impl Fn(
            &mut SslRef,
            &[u8],
            SslSignatureAlgorithm,
            &mut [u8],
        ) -> Result<usize, PrivateKeyMethodError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.sign = Box::new(sign);

        self
    }

    pub(super) fn complete(
        mut self,
        complete: impl Fn(&mut SslRef, &mut [u8]) -> Result<usize, PrivateKeyMethodError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.complete = Box::new(complete);

        self
    }
}

impl PrivateKeyMethod for Method {
    fn sign(
        &self,
        ssl: &mut SslRef,
        input: &[u8],
        signature_algorithm: SslSignatureAlgorithm,
        output: &mut [u8],
    ) -> Result<usize, PrivateKeyMethodError> {
        (self.sign)(ssl, input, signature_algorithm, output)
    }

    fn decrypt(
        &self,
        ssl: &mut SslRef,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, PrivateKeyMethodError> {
        (self.decrypt)(ssl, input, output)
    }

    fn complete(
        &self,
        ssl: &mut SslRef,
        output: &mut [u8],
    ) -> Result<usize, PrivateKeyMethodError> {
        (self.complete)(ssl, output)
    }
}

#[test]
fn native_private_key_method_table_has_static_identity() {
    use crate::ssl::callbacks::private_key_method_descriptor;
    let table = private_key_method_descriptor();
    assert!(std::ptr::eq(table, private_key_method_descriptor()));
    assert!(table.sign.is_some());
    assert!(table.decrypt.is_some());
    assert!(table.complete.is_some());
}

fn builder_with_private_key_method(method: Method) -> Builder {
    let mut builder = Server::builder();

    builder.ctx().set_private_key_method(method).unwrap();

    builder
}

#[test]
fn test_sign_failure() {
    let called_sign = Arc::new(AtomicBool::new(false));
    let called_sign_clone = called_sign.clone();

    let mut builder = builder_with_private_key_method(Method::new().sign(move |_, _, _, _| {
        called_sign_clone.store(true, Ordering::SeqCst);

        Err(PrivateKeyMethodError::FAILURE)
    }));

    builder.err_cb(|error| {
        let HandshakeError::Failure(mid_handshake) = error else {
            panic!("should be Failure");
        };

        assert_eq!(mid_handshake.error().code(), ErrorCode::SSL);
    });

    let server = builder.build();
    let client = server.client_with_root_ca();

    client.connect_err();

    assert!(called_sign.load(Ordering::SeqCst));
}

#[test]
fn invalid_private_key_output_fails_handshake() {
    let checked_output = Arc::new(AtomicBool::new(false));
    let checked = checked_output.clone();
    let mut builder =
        builder_with_private_key_method(Method::new().sign(move |_, _, _, output| {
            checked.store(output.iter().all(|&byte| byte == 0), Ordering::SeqCst);
            Ok(output.len() + 1)
        }));
    builder.should_error();
    let server = builder.build();
    server.client_with_root_ca().connect_err();
    assert!(checked_output.load(Ordering::SeqCst));
}

#[test]
fn private_key_callback_panic_fails_handshake() {
    let invoked = Arc::new(AtomicBool::new(false));
    let called = invoked.clone();
    let mut builder = builder_with_private_key_method(Method::new().sign(move |_, _, _, _| {
        called.store(true, Ordering::SeqCst);
        panic!("application signature callback failed");
    }));
    builder.should_error();
    let server = builder.build();
    server.client_with_root_ca().connect_err();
    assert!(invoked.load(Ordering::SeqCst));
}

#[test]
fn test_sign_retry_complete_failure() {
    let called_complete = Arc::new(AtomicUsize::new(0));
    let called_complete_clone = called_complete.clone();

    let mut builder = builder_with_private_key_method(
        Method::new()
            .sign(|_, _, _, _| Err(PrivateKeyMethodError::RETRY))
            .complete(move |_, _| {
                let old = called_complete_clone.fetch_add(1, Ordering::SeqCst);

                Err(if old == 0 {
                    PrivateKeyMethodError::RETRY
                } else {
                    PrivateKeyMethodError::FAILURE
                })
            }),
    );

    builder.err_cb(|error| {
        let HandshakeError::WouldBlock(mid_handshake) = error else {
            panic!("should be WouldBlock");
        };

        assert!(mid_handshake.error().would_block());
        assert_eq!(
            mid_handshake.error().code(),
            ErrorCode::WANT_PRIVATE_KEY_OPERATION
        );

        let HandshakeError::WouldBlock(mid_handshake) = mid_handshake.handshake().unwrap_err()
        else {
            panic!("should be WouldBlock");
        };

        assert_eq!(
            mid_handshake.error().code(),
            ErrorCode::WANT_PRIVATE_KEY_OPERATION
        );

        let HandshakeError::Failure(mid_handshake) = mid_handshake.handshake().unwrap_err() else {
            panic!("should be Failure");
        };

        assert_eq!(mid_handshake.error().code(), ErrorCode::SSL);
    });

    let server = builder.build();
    let client = server.client_with_root_ca();

    client.connect_err();

    assert_eq!(called_complete.load(Ordering::SeqCst), 2);
}

#[test]
fn test_sign_ok() {
    let server = builder_with_private_key_method(Method::new().sign(
        |_, input, signature_algorithm, output| {
            assert_eq!(
                signature_algorithm,
                SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256,
            );

            Ok(sign_with_default_config(input, output))
        },
    ))
    .build();

    let client = server.client_with_root_ca();

    client.connect();
}

#[test]
fn test_sign_retry_complete_ok() {
    let input_cell = Arc::new(OnceLock::new());
    let input_cell_clone = input_cell.clone();

    let mut builder = builder_with_private_key_method(
        Method::new()
            .sign(move |_, input, _, _| {
                input_cell.set(input.to_owned()).unwrap();

                Err(PrivateKeyMethodError::RETRY)
            })
            .complete(move |_, output| {
                let input = input_cell_clone.get().unwrap();

                Ok(sign_with_default_config(input, output))
            }),
    );

    builder.err_cb(|error| {
        let HandshakeError::WouldBlock(mid_handshake) = error else {
            panic!("should be WouldBlock");
        };

        let mut socket = mid_handshake.handshake().unwrap();

        socket.write_all(&[0]).unwrap();
    });

    let server = builder.build();
    let client = server.client_with_root_ca();

    client.connect();
}

#[test]
fn pending_private_key_operation_uses_selected_credential_after_context_switch() {
    let wrong = Arc::new(AtomicUsize::new(0));
    // Build the replacement context without starting a second server.
    let mut replacement = crate::ssl::SslContext::builder(crate::ssl::SslMethod::tls()).unwrap();
    replacement
        .set_certificate_chain_file("test/cert.pem")
        .unwrap();
    let invoked = Arc::clone(&wrong);
    replacement
        .set_private_key_method(Method::new().complete(move |_, _| {
            invoked.fetch_add(1, Ordering::SeqCst);
            Err(PrivateKeyMethodError::FAILURE)
        }))
        .unwrap();
    let replacement = replacement.build();
    let message = Arc::new(OnceLock::new());
    let saved = Arc::clone(&message);
    let complete_calls = Arc::new(AtomicUsize::new(0));
    let completed = Arc::clone(&complete_calls);
    let mut builder = builder_with_private_key_method(
        Method::new()
            .sign(move |ssl, input, _, _| {
                saved.set(input.to_owned()).unwrap();
                ssl.set_ssl_context(&replacement).unwrap();
                Err(PrivateKeyMethodError::RETRY)
            })
            .complete(move |_, output| {
                completed.fetch_add(1, Ordering::SeqCst);
                Ok(sign_with_default_config(message.get().unwrap(), output))
            }),
    );
    builder.should_error();
    builder.err_cb(|error| {
        let HandshakeError::WouldBlock(handshake) = error else {
            panic!("expected pending private-key operation")
        };
        let mut stream = handshake.handshake().unwrap();
        stream.write_all(&[0]).unwrap();
    });
    let server = builder.build();
    server.client_with_root_ca().connect();
    assert_eq!(complete_calls.load(Ordering::SeqCst), 1);
    assert_eq!(wrong.load(Ordering::SeqCst), 0);
}

#[test]
fn replacing_private_key_method_releases_owned_state() {
    use crate::ssl::{SslContext, SslMethod};
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let token = Arc::new(());
    let captured = Arc::clone(&token);
    ctx.set_private_key_method(Method::new().sign(move |_, _, _, _| {
        // Retain the captured Arc until this callback is dropped.
        std::hint::black_box(&captured);
        Err(PrivateKeyMethodError::FAILURE)
    }))
    .unwrap();
    assert_eq!(Arc::strong_count(&token), 2);
    ctx.set_private_key(&PKey::private_key_from_pem(KEY).unwrap())
        .unwrap();
    assert_eq!(Arc::strong_count(&token), 1);
}

#[cfg(feature = "rpk")]
#[test]
fn raw_public_key_uses_credential_specific_method() {
    use crate::ssl::{CertificateType, SslAlert, SslCredential, SslVerifyError, SslVerifyMode};
    let invoked = Arc::new(AtomicBool::new(false));
    let called = invoked.clone();
    let key = PKey::private_key_from_pem(KEY).unwrap();
    let mut credential = SslCredential::new_raw_public_key().unwrap();
    credential
        .set_spki_bytes(Some(&key.public_key_to_der().unwrap()))
        .unwrap();
    credential
        .set_private_key_method(Method::new().sign(move |_, input, algorithm, output| {
            assert_eq!(algorithm, SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256);
            called.store(true, Ordering::SeqCst);
            Ok(sign_with_default_config(input, output))
        }))
        .unwrap();
    let credential = credential.build().unwrap();
    // The context-wide handler has exactly the same Rust type but must not run.
    let mut builder = builder_with_private_key_method(
        Method::new().sign(|_, _, _, _| Err(PrivateKeyMethodError::FAILURE)),
    );
    builder.ctx().add_credential(&credential).unwrap();
    drop(credential);
    let server = builder.build();
    let mut client = server.client();
    client
        .ctx()
        .set_server_certificate_types(&[CertificateType::RAW_PUBLIC_KEY])
        .unwrap();
    client
        .ctx()
        .set_verify_algorithm_prefs(&[SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256])
        .unwrap();
    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            if ssl.peer_pubkey().is_some_and(|peer| peer.public_eq(&key)) {
                Ok(())
            } else {
                Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
            }
        })
        .unwrap();
    client.connect();
    assert!(invoked.load(Ordering::SeqCst));
}

fn sign_with_default_config(input: &[u8], output: &mut [u8]) -> usize {
    let pkey = PKey::private_key_from_pem(KEY).unwrap();
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey).unwrap();

    signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
    signer
        .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
        .unwrap();

    signer.update(input).unwrap();

    signer.sign(output).unwrap()
}
