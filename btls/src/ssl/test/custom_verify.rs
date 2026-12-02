use super::server::Server;
use crate::ssl::SslRef;
use crate::ssl::{ErrorCode, HandshakeError, SslAlert, SslVerifyMode};
use crate::x509::X509StoreContext;
use crate::{hash::MessageDigest, ssl::SslVerifyError};
use hex;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn untrusted_callback_override_bad() {
    let mut server = Server::builder();

    server.err_cb(|err| {
        let HandshakeError::Failure(handshake) = err else {
            panic!("expected failure error");
        };

        assert_eq!(
            handshake.error().to_string(),
            "[SSLV3_ALERT_CERTIFICATE_REVOKED]"
        );
    });

    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |_| {
            Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REVOKED))
        })
        .unwrap();

    client.connect_err();
}

#[test]
fn untrusted_callback_override_ok() {
    let server = Server::builder().build();
    let mut client = server.client();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |ssl| {
            assert!(ssl.peer_cert_chain().is_some());

            Ok(())
        })
        .unwrap();

    client.connect();
}

#[test]
fn untrusted_with_set_cert() {
    let mut server = Server::builder();

    server.should_error();

    let server = server.build();
    let mut client = server.client();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            let store = ssl.ssl_context().cert_store().unwrap();
            let cert = ssl.peer_certificate().unwrap();
            let cert_chain = ssl.peer_cert_chain().unwrap();

            assert_eq!(store.objects().unwrap().len(), 0);

            X509StoreContext::new()
                .unwrap()
                .init(store, &cert, cert_chain, |store_ctx| {
                    assert!(!store_ctx.verify_cert().unwrap());
                    assert!(store_ctx.verify_result().is_err());

                    Ok(())
                })
                .unwrap();

            Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_UNKNOWN))
        })
        .unwrap();

    client.connect_err();
}

#[test]
fn trusted_with_set_cert() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            let store = ssl.ssl_context().cert_store().unwrap();
            let cert = ssl.peer_certificate().unwrap();
            let cert_chain = ssl.peer_cert_chain().unwrap();

            assert_eq!(store.objects().unwrap().len(), 1);

            X509StoreContext::new()
                .unwrap()
                .init(store, &cert, cert_chain, |store_ctx| {
                    assert!(store_ctx.verify_cert().unwrap());
                    assert_eq!(store_ctx.verify_result(), Ok(()));

                    Ok(())
                })
                .unwrap();

            Ok(())
        })
        .unwrap();

    client.connect();
}

#[test]
fn trusted_callback_override_ok() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |ssl| {
            assert!(ssl.peer_certificate().is_some());

            Ok(())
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
        .set_custom_verify_callback(SslVerifyMode::PEER, |_| {
            Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_UNKNOWN))
        })
        .unwrap();

    client.connect_err();
}

fn check_peer_digest(ssl: &SslRef) {
    let cert = ssl.peer_certificate().unwrap();
    let digest = cert.digest(MessageDigest::sha1()).unwrap();
    assert_eq!(hex::encode(digest), super::TEST_CERT_DIGEST);
}

#[test]
fn callback() {
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);
    let server = Server::builder().build();
    let mut client = server.client();
    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, _| {
            panic!("verify callback should not be called");
        })
        .unwrap();
    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |ssl| {
            CALLED_BACK.store(true, Ordering::SeqCst);
            check_peer_digest(ssl);
            Ok(())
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
    client
        .ssl()
        .set_verify_callback(SslVerifyMode::PEER, |_, _| {
            panic!("verify callback should not be called");
        })
        .unwrap();
    client
        .ssl()
        .set_custom_verify_callback(SslVerifyMode::PEER, |ssl| {
            CALLED_BACK.store(true, Ordering::SeqCst);
            check_peer_digest(ssl);
            Ok(())
        })
        .unwrap();
    client.connect();
    assert!(CALLED_BACK.load(Ordering::SeqCst));
}

#[test]
fn both_callback() {
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);
    let server = Server::builder().build();
    let mut client = server.client();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |_| {
            panic!("verify callback should not be called");
        })
        .unwrap();

    let mut client = client.build().builder();
    let expected = super::TEST_CERT_DIGEST;

    client
        .ssl()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            CALLED_BACK.store(true, Ordering::SeqCst);

            let cert = ssl.peer_certificate().unwrap();
            let digest = cert.digest(MessageDigest::sha1()).unwrap();

            assert_eq!(hex::encode(digest), expected);

            Ok(())
        })
        .unwrap();

    client.connect();
    assert!(CALLED_BACK.load(Ordering::SeqCst));
}

#[test]
fn retry() {
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);
    let mut server = Server::builder();

    server.err_cb(|err| {
        let HandshakeError::Failure(handshake) = err else {
            panic!("expected failure error");
        };

        assert_eq!(
            handshake.error().to_string(),
            "[SSLV3_ALERT_CERTIFICATE_REVOKED]"
        );
    });

    let server = server.build();
    let mut client = server.client();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |_| {
            if !CALLED_BACK.swap(true, Ordering::SeqCst) {
                return Err(SslVerifyError::Retry);
            }

            Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REVOKED))
        })
        .unwrap();

    let HandshakeError::WouldBlock(handshake) = client.connect_err() else {
        panic!("should be WouldBlock");
    };

    assert!(CALLED_BACK.load(Ordering::SeqCst));
    assert!(handshake.error().would_block());
    assert_eq!(handshake.error().code(), ErrorCode::WANT_CERTIFICATE_VERIFY);
    handshake.handshake().unwrap_err();
}

#[test]
fn replacing_pending_async_verifier_discards_old_result() {
    use crate::ssl::BoxCustomVerifyFinish;
    use std::future::poll_fn;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Poll, Waker};

    let mut server = Server::builder();
    server.err_cb(|error| {
        let HandshakeError::Failure(handshake) = error else {
            panic!("expected fatal verification alert");
        };
        assert_eq!(
            handshake.error().to_string(),
            "[SSLV3_ALERT_CERTIFICATE_REVOKED]"
        );
    });
    let server = server.build();
    let old_polls = Arc::new(AtomicUsize::new(0));
    let mut client = server.client();
    let polls = Arc::clone(&old_polls);
    client
        .ctx()
        .set_async_custom_verify_callback(SslVerifyMode::PEER, move |_| {
            let polls = Arc::clone(&polls);
            Ok(Box::pin(poll_fn(move |_| {
                if polls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Poll::Pending
                } else {
                    let accept: BoxCustomVerifyFinish = Box::new(|_| Ok(()));
                    Poll::Ready(Ok(accept))
                }
            })))
        })
        .unwrap();
    let mut client = client.build().builder();
    client
        .ssl()
        .set_task_waker(Some(Waker::noop().clone()))
        .unwrap();
    let HandshakeError::WouldBlock(mut handshake) = client.connect_err() else {
        panic!("expected pending verifier");
    };
    assert_eq!(handshake.error().code(), ErrorCode::WANT_CERTIFICATE_VERIFY);
    let new_calls = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&new_calls);
    handshake
        .ssl_mut()
        .set_async_custom_verify_callback(SslVerifyMode::PEER, move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(Box::pin(async { Err(SslAlert::CERTIFICATE_REVOKED) }))
        })
        .unwrap();
    assert!(matches!(
        handshake.handshake(),
        Err(HandshakeError::Failure(_))
    ));
    assert_eq!(old_polls.load(Ordering::SeqCst), 1);
    assert_eq!(new_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn clearing_custom_verifiers_restores_native_verification() {
    use std::sync::Arc;
    let mut server = Server::builder();
    server.expected_connections_count(3);
    server.should_error_when(|attempt| attempt != 0);
    let server = server.build();
    let old = Arc::new(());
    let captured = Arc::clone(&old);
    let mut client = server.client();
    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |_| {
            // Retain the captured Arc until this callback is dropped.
            std::hint::black_box(&captured);
            Ok(())
        })
        .unwrap();
    assert_eq!(Arc::strong_count(&old), 2);
    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |_| Ok(()))
        .unwrap();
    assert_eq!(Arc::strong_count(&old), 1);
    let client = client.build();
    client.builder().connect();
    let mut cleared = client.builder();
    let captured = Arc::clone(&old);
    cleared
        .ssl()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |_| {
            // Retain the captured Arc until this callback is dropped.
            std::hint::black_box(&captured);
            Ok(())
        })
        .unwrap();
    assert_eq!(Arc::strong_count(&old), 2);
    cleared
        .ssl()
        .clear_custom_verify_callback(SslVerifyMode::PEER)
        .unwrap();
    assert_eq!(Arc::strong_count(&old), 1);
    cleared.connect_err();
    let mut cleared = server.client();
    cleared
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |_| Ok(()))
        .unwrap();
    cleared
        .ctx()
        .clear_custom_verify_callback(SslVerifyMode::PEER)
        .unwrap();
    cleared.connect_err();
}

#[test]
fn clearing_pending_custom_verifier_drops_future_before_handshake_resumes() {
    use crate::ssl::BoxCustomVerifyFinish;
    use std::sync::Arc;
    use std::task::Waker;
    let mut server = Server::builder();
    server.should_error();
    let server = server.build();
    let token = Arc::new(());
    let captured = Arc::clone(&token);
    let mut client = server.client();
    client
        .ctx()
        .set_async_custom_verify_callback(SslVerifyMode::PEER, move |_| {
            let token = Arc::clone(&captured);
            Ok(Box::pin(async move {
                let result =
                    std::future::pending::<Result<BoxCustomVerifyFinish, SslAlert>>().await;
                drop(token);
                result
            }))
        })
        .unwrap();
    let mut client = client.build().builder();
    client
        .ssl()
        .set_task_waker(Some(Waker::noop().clone()))
        .unwrap();
    let HandshakeError::WouldBlock(mut handshake) = client.connect_err() else {
        panic!("expected pending verifier");
    };
    assert_eq!(handshake.error().code(), ErrorCode::WANT_CERTIFICATE_VERIFY);
    assert_eq!(Arc::strong_count(&token), 3);
    handshake
        .ssl_mut()
        .clear_custom_verify_callback(SslVerifyMode::PEER)
        .unwrap();
    assert_eq!(Arc::strong_count(&token), 2);
    assert!(matches!(
        handshake.handshake(),
        Err(HandshakeError::Failure(_))
    ));
}

#[test]
fn copied_custom_verifier_survives_context_switch() {
    use crate::ssl::{SslContextBuilder, SslMethod};
    use std::sync::Arc;

    fn policy(
        called: Arc<AtomicBool>,
        accept: bool,
    ) -> impl Fn(&mut SslRef) -> Result<(), SslVerifyError> {
        move |ssl| {
            called.store(true, Ordering::SeqCst);
            if accept {
                check_peer_digest(ssl);
                Ok(())
            } else {
                Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_UNKNOWN))
            }
        }
    }

    let called = Arc::new(AtomicBool::new(false));
    let replacement_called = Arc::new(AtomicBool::new(false));
    let server = Server::builder().build();
    let mut client = server.client();
    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, policy(called.clone(), true))
        .unwrap();
    let mut replacement = SslContextBuilder::new(SslMethod::tls()).unwrap();
    replacement
        .set_custom_verify_callback(
            SslVerifyMode::PEER,
            policy(replacement_called.clone(), false),
        )
        .unwrap();
    let replacement = replacement.build();
    let mut client = client.build().builder();
    client.ssl().set_ssl_context(&replacement).unwrap();
    client.connect();
    assert!(called.load(Ordering::SeqCst));
    assert!(!replacement_called.load(Ordering::SeqCst));
}

#[test]
fn verifier_cannot_change_its_own_policy_during_invocation() {
    let mut server = Server::builder();
    server.err_cb(|error| {
        let HandshakeError::Failure(handshake) = error else {
            panic!("expected fatal verification alert");
        };
        assert_eq!(
            handshake.error().to_string(),
            "[SSLV3_ALERT_CERTIFICATE_REVOKED]"
        );
    });
    let server = server.build();
    let mut client = server.client();
    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |ssl| {
            assert!(ssl.set_verify_mode(SslVerifyMode::NONE).is_err());
            assert!(
                ssl.set_verify_callback(SslVerifyMode::NONE, |_, _| true)
                    .is_err()
            );
            assert!(ssl.clear_verify_callback(SslVerifyMode::NONE).is_err());
            assert!(
                ssl.set_custom_verify_callback(SslVerifyMode::NONE, |_| Ok(()))
                    .is_err()
            );
            assert!(
                ssl.clear_custom_verify_callback(SslVerifyMode::NONE)
                    .is_err()
            );
            assert_eq!(ssl.verify_mode().unwrap(), SslVerifyMode::PEER);
            Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REVOKED))
        })
        .unwrap();
    assert!(matches!(client.connect_err(), HandshakeError::Failure(_)));
}

#[test]
fn async_verifier_replacement_is_rejected_during_creation_and_completion() {
    use crate::ssl::BoxCustomVerifyFinish;
    use std::future::poll_fn;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Poll, Waker};

    let server = Server::builder().build();
    let calls = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicBool::new(false));
    let mut client = server.client().build().builder();
    let callback_calls = Arc::clone(&calls);
    let callback_completed = Arc::clone(&completed);
    client
        .ssl()
        .set_async_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            callback_calls.fetch_add(1, Ordering::SeqCst);
            assert!(
                ssl.clear_custom_verify_callback(SslVerifyMode::NONE)
                    .is_err()
            );
            assert!(
                ssl.set_async_custom_verify_callback(SslVerifyMode::NONE, |_| Ok(Box::pin(
                    async { Err(SslAlert::INTERNAL_ERROR) }
                )))
                .is_err()
            );
            let mut first = true;
            let completed = Arc::clone(&callback_completed);
            Ok(Box::pin(poll_fn(move |_| {
                if std::mem::take(&mut first) {
                    Poll::Pending
                } else {
                    let completed = Arc::clone(&completed);
                    let finish: BoxCustomVerifyFinish = Box::new(move |ssl| {
                        assert!(
                            ssl.set_custom_verify_callback(SslVerifyMode::NONE, |_| Ok(()))
                                .is_err()
                        );
                        assert!(
                            ssl.clear_custom_verify_callback(SslVerifyMode::NONE)
                                .is_err()
                        );
                        assert_eq!(ssl.verify_mode().unwrap(), SslVerifyMode::PEER);
                        completed.store(true, Ordering::SeqCst);
                        Ok(())
                    });
                    Poll::Ready(Ok(finish))
                }
            })))
        })
        .unwrap();
    client
        .ssl()
        .set_task_waker(Some(Waker::noop().clone()))
        .unwrap();
    let HandshakeError::WouldBlock(handshake) = client.connect_err() else {
        panic!("expected pending verifier");
    };
    assert_eq!(handshake.error().code(), ErrorCode::WANT_CERTIFICATE_VERIFY);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!completed.load(Ordering::SeqCst));
    let mut stream = handshake.handshake().unwrap();
    std::io::Read::read_exact(&mut stream, &mut [0]).unwrap();
    assert!(completed.load(Ordering::SeqCst));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
