//! ML-KEM (FIPS 203) post-quantum key encapsulation.
//!
//! ML-KEM is a low-level cryptographic primitive. For most applications,
//! using higher-level constructions like HPKE is preferred.
//! Note that it's also enabled in TLS by default, in the X25519MLKEM768 exchange.
//!
//! Provides ML-KEM-768 (recommended) and ML-KEM-1024 variants via [`Algorithm`].
//!
//! ```
//! use btls::mlkem::{Algorithm, MlKemPrivateKey};
//!
//! let (public_key, private_key) = MlKemPrivateKey::generate(Algorithm::MlKem768).unwrap();
//! let (ciphertext, shared_secret) = public_key.encapsulate();
//! let decrypted = private_key.decapsulate(&ciphertext).unwrap();
//! assert_eq!(shared_secret, decrypted);
//! ```

use std::fmt;
use std::mem::MaybeUninit;
use std::sync::Arc;

use crate::cvt;
use crate::error::ErrorStack;
use crate::ffi;
use crate::ffi::cbs_init;
use crate::secret_material::SecretMaterial;

/// Private key seed size (64 bytes).
pub const PRIVATE_KEY_SEED_BYTES: usize = ffi::MLKEM_SEED_BYTES as usize;

/// Shared secret size (32 bytes).
pub const SHARED_SECRET_BYTES: usize = ffi::MLKEM_SHARED_SECRET_BYTES as usize;

/// Raw bytes of the private key seed ([`PRIVATE_KEY_SEED_BYTES`] long)
pub type MlKemPrivateKeySeed = [u8; PRIVATE_KEY_SEED_BYTES];

/// Owned shared secret, cleansed on drop and redacted in debug output.
/// Borrow the bytes for use in a key derivation function or AEAD.
pub struct MlKemSharedSecret([u8; SHARED_SECRET_BYTES]);

impl MlKemSharedSecret {
    /// Borrows the fixed-width shared secret without copying it.
    #[must_use = "Use the secret only in the intended key derivation operation."]
    pub const fn as_bytes(&self) -> &[u8; SHARED_SECRET_BYTES] {
        &self.0
    }
}

impl AsRef<[u8]> for MlKemSharedSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl PartialEq for MlKemSharedSecret {
    fn eq(&self, other: &Self) -> bool {
        crate::memcmp::eq(&self.0, &other.0)
    }
}

impl Eq for MlKemSharedSecret {}

impl fmt::Debug for MlKemSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKemSharedSecret([redacted])")
    }
}

impl Drop for MlKemSharedSecret {
    fn drop(&mut self) {
        crate::util::cleanse(&mut self.0);
    }
}

/// ML-KEM runtime algorithm selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// Recommended. AES-192 equivalent security.
    MlKem768,
    /// AES-256 equivalent security.
    MlKem1024,
}

impl Algorithm {
    /// Returns 1184 for ML-KEM-768, 1568 for ML-KEM-1024.
    #[must_use = "Use the returned length or capacity to size buffers or validate input."]
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::MlKem768 => MlKem768PublicKey::PUBLIC_KEY_BYTES,
            Self::MlKem1024 => MlKem1024PublicKey::PUBLIC_KEY_BYTES,
        }
    }

    /// Returns 1088 for ML-KEM-768, 1568 for ML-KEM-1024.
    #[must_use = "Use the returned length or capacity to size buffers or validate input."]
    pub const fn ciphertext_bytes(self) -> usize {
        match self {
            Self::MlKem768 => MlKem768PrivateKey::CIPHERTEXT_BYTES,
            Self::MlKem1024 => MlKem1024PrivateKey::CIPHERTEXT_BYTES,
        }
    }
}

#[derive(Clone)]
pub struct MlKemPublicKey(Either<Arc<MlKem768PublicKey>, Arc<MlKem1024PublicKey>>);

#[derive(Clone)]
pub struct MlKemPrivateKey(Either<Arc<MlKem768PrivateKey>, Arc<MlKem1024PrivateKey>>);

#[derive(Clone)]
enum Either<T768, T1024> {
    MlKem768(T768),
    MlKem1024(T1024),
}

impl<T768, T1024> Either<T768, T1024> {
    const fn algorithm(&self) -> Algorithm {
        match self {
            Self::MlKem768(_) => Algorithm::MlKem768,
            Self::MlKem1024(_) => Algorithm::MlKem1024,
        }
    }
}

impl MlKemPrivateKey {
    /// Generates a new key pair, returning `(public_key, private_key)`.
    ///
    /// The private key is a 64-byte seed. Keep it secret.
    ///
    /// # Errors
    ///
    /// Returns an error if native key generation or public-key parsing fails.
    pub fn generate(algorithm: Algorithm) -> Result<(MlKemPublicKey, Self), ErrorStack> {
        match algorithm {
            Algorithm::MlKem768 => {
                let (pk, sk) = MlKem768PrivateKey::generate()?;
                Ok((
                    MlKemPublicKey(Either::MlKem768(pk)),
                    Self(Either::MlKem768(sk)),
                ))
            }
            Algorithm::MlKem1024 => {
                let (pk, sk) = MlKem1024PrivateKey::generate()?;
                Ok((
                    MlKemPublicKey(Either::MlKem1024(pk)),
                    Self(Either::MlKem1024(sk)),
                ))
            }
        }
    }
}

impl MlKemPublicKey {
    /// Parses and validates a serialized public key for the selected parameter set.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid length or malformed encoded public key.
    pub fn from_slice(algorithm: Algorithm, public_key: &[u8]) -> Result<Self, ErrorStack> {
        match algorithm {
            Algorithm::MlKem768 => Ok(Self(Either::MlKem768(Arc::new(
                MlKem768PublicKey::from_slice(public_key)?,
            )))),
            Algorithm::MlKem1024 => Ok(Self(Either::MlKem1024(Arc::new(
                MlKem1024PublicKey::from_slice(public_key)?,
            )))),
        }
    }

    /// Serialized bytes of the public key
    #[must_use = "Consume the serialized public key or compare it to another encoded key."]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Either::MlKem768(pk) => &pk.bytes,
            Either::MlKem1024(pk) => &pk.bytes,
        }
    }

    /// Encapsulates a shared secret with the given public key, returning
    /// its ciphertext and the corresponding secret bytes.
    ///
    /// The native encapsulation primitive is infallible for a validated
    /// public key, and writes exactly the parameter set's fixed output sizes.
    #[must_use = "Use the ciphertext and secret produced by key encapsulation."]
    pub fn encapsulate(&self) -> (Vec<u8>, MlKemSharedSecret) {
        match &self.0 {
            Either::MlKem768(pk) => {
                let (ciphertext, secret) = pk.encapsulate();
                (ciphertext.to_vec(), secret)
            }
            Either::MlKem1024(pk) => {
                let (ciphertext, secret) = pk.encapsulate();
                (ciphertext.to_vec(), secret)
            }
        }
    }

    /// Query public key and ciphertext length
    #[must_use = "Use the key parameter set when interpreting its fixed-size representations."]
    pub const fn algorithm(&self) -> Algorithm {
        self.0.algorithm()
    }
}

impl MlKemPrivateKey {
    /// Expands the private key from its fixed-length seed.
    ///
    /// # Errors
    ///
    /// Returns an error if native key expansion fails.
    pub fn from_seed(
        algorithm: Algorithm,
        private_seed: &MlKemPrivateKeySeed,
    ) -> Result<Self, ErrorStack> {
        match algorithm {
            Algorithm::MlKem768 => Ok(Self(Either::MlKem768(MlKem768PrivateKey::from_seed(
                private_seed,
            )?))),
            Algorithm::MlKem1024 => Ok(Self(Either::MlKem1024(MlKem1024PrivateKey::from_seed(
                private_seed,
            )?))),
        }
    }

    /// Secret seed bytes of this private key
    #[must_use = "Handle the private seed only through an explicit export or derivation operation."]
    pub fn seed_bytes(&self) -> &MlKemPrivateKeySeed {
        match &self.0 {
            Either::MlKem768(sk) => &sk.seed,
            Either::MlKem1024(sk) => &sk.seed,
        }
    }

    /// Derives the public key from this private key, including after seed restoration.
    /// # Errors
    /// Native public-key encoding fails or returns an unexpected length.
    pub fn public_key(&self) -> Result<MlKemPublicKey, ErrorStack> {
        match &self.0 {
            Either::MlKem768(sk) => sk
                .public_key()
                .map(|key| MlKemPublicKey(Either::MlKem768(Arc::new(key)))),
            Either::MlKem1024(sk) => sk
                .public_key()
                .map(|key| MlKemPublicKey(Either::MlKem1024(Arc::new(key)))),
        }
    }

    /// Decapsulates a shared secret from a ciphertext using the private key.
    ///
    /// An invalid ciphertext of the correct length produces a deterministic,
    /// pseudorandom fallback secret (implicit rejection), not an error. Use
    /// authenticated encryption or explicit key confirmation to detect rejection.
    /// # Errors
    /// The ciphertext length is incorrect or the native operation fails.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<MlKemSharedSecret, ErrorStack> {
        match &self.0 {
            Either::MlKem768(sk) => {
                let ct: &[u8; MlKem768PrivateKey::CIPHERTEXT_BYTES] = ciphertext
                    .try_into()
                    .map_err(|_| ErrorStack::internal_error_str("invalid ciphertext length"))?;
                sk.decapsulate(ct)
            }
            Either::MlKem1024(sk) => {
                let ct: &[u8; MlKem1024PrivateKey::CIPHERTEXT_BYTES] = ciphertext
                    .try_into()
                    .map_err(|_| ErrorStack::internal_error_str("invalid ciphertext length"))?;
                sk.decapsulate(ct)
            }
        }
    }

    /// Query public key and ciphertext length
    #[must_use = "Use the key parameter set when interpreting its fixed-size representations."]
    pub const fn algorithm(&self) -> Algorithm {
        self.0.algorithm()
    }
}

// All sizes, native types and entrypoints belong to the same parameter set.
// Shared handles keep one immutable native key representation per generated
// or restored key. The last private owner cleanses the secret.
macro_rules! define_mlkem {
    (
        $private:ident, $public:ident, $native_private:ident, $native_public:ident,
        $ciphertext_bytes:ident, $public_bytes:ident,
        $generate:ident, $restore:ident, $derive_public:ident, $marshal:ident,
        $decap:ident, $parse:ident, $encap:ident
    ) => {
        /// Native expanded ML-KEM private key.
        ///
        /// Caches the expanded key for fast decapsulation.
        type $private = SecretMaterial<ffi::$native_private, PRIVATE_KEY_SEED_BYTES>;

        impl $private {
            pub const CIPHERTEXT_BYTES: usize = ffi::$ciphertext_bytes as usize;

            /// Generate a new key pair.
            fn generate() -> Result<(Arc<$public>, Arc<Self>), ErrorStack> {
                ffi::init();
                let mut bytes = [0; $public::PUBLIC_KEY_BYTES];
                // SAFETY: The public and seed buffers have the exact native
                // widths, and generation initializes the matching opaque key.
                let private = unsafe {
                    Self::initialize(|seed, expanded| {
                        ffi::$generate(bytes.as_mut_ptr(), seed.as_mut_ptr(), expanded);
                        Ok(())
                    })
                }?;
                // SAFETY: generation initialized the immutable expanded key.
                // Reuse its parsed public representation rather than reparse the
                // serialized bytes that the same native generator just wrote.
                let parsed = unsafe {
                    let mut public = MaybeUninit::<ffi::$native_public>::zeroed();
                    ffi::$derive_public(public.as_mut_ptr(), private.expanded_ptr());
                    public.assume_init()
                };
                Ok((Arc::new($public { bytes, parsed }), private))
            }

            /// Restore private key from seed.
            fn from_seed(seed: &MlKemPrivateKeySeed) -> Result<Arc<Self>, ErrorStack> {
                ffi::init();
                // SAFETY: The fixed-width seed is copied into the final
                // allocation; native success initializes the opaque key.
                unsafe {
                    Self::initialize(|stored, expanded| {
                        stored.copy_from_slice(seed);
                        cvt(ffi::$restore(expanded, stored.as_ptr(), stored.len()))
                    })
                }
            }

            /// Derive the public key.
            fn public_key(&self) -> Result<$public, ErrorStack> {
                // SAFETY: expanded key is valid, buffers correctly sized
                unsafe {
                    ffi::init();
                    let mut parsed: MaybeUninit<ffi::$native_public> = MaybeUninit::zeroed();
                    ffi::$derive_public(parsed.as_mut_ptr(), self.expanded_ptr());

                    let mut bytes = [0u8; $public::PUBLIC_KEY_BYTES];
                    let mut cbb: MaybeUninit<ffi::CBB> = MaybeUninit::zeroed();
                    cvt(ffi::CBB_init_fixed(
                        cbb.as_mut_ptr(),
                        bytes.as_mut_ptr(),
                        bytes.len(),
                    ))?;
                    let result = cvt(ffi::$marshal(cbb.as_mut_ptr(), parsed.as_ptr()))
                        .and_then(|()| cvt(ffi::CBB_flush(cbb.as_mut_ptr())));
                    let written = if result.is_ok() {
                        ffi::CBB_len(cbb.as_ptr())
                    } else {
                        0
                    };
                    ffi::CBB_cleanup(cbb.as_mut_ptr());
                    result?;
                    if written != bytes.len() {
                        return Err(ErrorStack::internal_error_str(
                            "invalid encoded ML-KEM public key length",
                        ));
                    }

                    Ok($public {
                        bytes,
                        parsed: parsed.assume_init(),
                    })
                }
            }

            /// Decapsulate to get the shared secret.
            fn decapsulate(
                &self,
                ciphertext: &[u8; Self::CIPHERTEXT_BYTES],
            ) -> Result<MlKemSharedSecret, ErrorStack> {
                // SAFETY: expanded key is valid, ciphertext is correctly sized
                unsafe {
                    ffi::init();
                    let mut shared_secret = MlKemSharedSecret([0; SHARED_SECRET_BYTES]);

                    cvt(ffi::$decap(
                        shared_secret.0.as_mut_ptr(),
                        ciphertext.as_ptr(),
                        ciphertext.len(),
                        self.expanded_ptr(),
                    ))?;
                    Ok(shared_secret)
                }
            }
        }

        /// Parsed native ML-KEM public key.
        struct $public {
            bytes: [u8; Self::PUBLIC_KEY_BYTES],
            parsed: ffi::$native_public,
        }

        impl $public {
            pub const PUBLIC_KEY_BYTES: usize = ffi::$public_bytes as usize;

            /// Parse and validate a public key.
            ///
            /// The slice must be [`Self::PUBLIC_KEY_BYTES`] long.
            fn from_slice(slice: &[u8]) -> Result<Self, ErrorStack> {
                if slice.len() != Self::PUBLIC_KEY_BYTES {
                    return Err(ErrorStack::internal_error_str("invalid public key length"));
                }

                // SAFETY: CBS correctly initialized, length already checked
                unsafe {
                    ffi::init();
                    let mut cbs = cbs_init(slice);
                    let mut parsed: MaybeUninit<ffi::$native_public> = MaybeUninit::zeroed();

                    cvt(ffi::$parse(parsed.as_mut_ptr(), &raw mut cbs))?;
                    if cbs.len != 0 {
                        return Err(ErrorStack::internal_error_str(
                            "trailing bytes after public key",
                        ));
                    }

                    let mut bytes = [0u8; Self::PUBLIC_KEY_BYTES];
                    bytes.copy_from_slice(slice);
                    Ok(Self {
                        bytes,
                        parsed: parsed.assume_init(),
                    })
                }
            }

            /// Encapsulates a random shared secret and returns ciphertext and secret.
            fn encapsulate(&self) -> ([u8; $private::CIPHERTEXT_BYTES], MlKemSharedSecret) {
                // SAFETY: buffers correctly sized, parsed key is valid
                unsafe {
                    ffi::init();
                    let mut ciphertext = [0u8; $private::CIPHERTEXT_BYTES];
                    let mut shared_secret = MlKemSharedSecret([0; SHARED_SECRET_BYTES]);

                    ffi::$encap(
                        ciphertext.as_mut_ptr(),
                        shared_secret.0.as_mut_ptr(),
                        &raw const self.parsed,
                    );

                    (ciphertext, shared_secret)
                }
            }
        }

        impl fmt::Debug for $public {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($public))
                    .field("bytes", &format_args!("[{}]", self.bytes.len()))
                    .finish()
            }
        }
    };
}

define_mlkem!(
    MlKem768PrivateKey,
    MlKem768PublicKey,
    MLKEM768_private_key,
    MLKEM768_public_key,
    MLKEM768_CIPHERTEXT_BYTES,
    MLKEM768_PUBLIC_KEY_BYTES,
    MLKEM768_generate_key,
    MLKEM768_private_key_from_seed,
    MLKEM768_public_from_private,
    MLKEM768_marshal_public_key,
    MLKEM768_decap,
    MLKEM768_parse_public_key,
    MLKEM768_encap
);

define_mlkem!(
    MlKem1024PrivateKey,
    MlKem1024PublicKey,
    MLKEM1024_private_key,
    MLKEM1024_public_key,
    MLKEM1024_CIPHERTEXT_BYTES,
    MLKEM1024_PUBLIC_KEY_BYTES,
    MLKEM1024_generate_key,
    MLKEM1024_private_key_from_seed,
    MLKEM1024_public_from_private,
    MLKEM1024_marshal_public_key,
    MLKEM1024_decap,
    MLKEM1024_parse_public_key,
    MLKEM1024_encap
);

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! mlkem_tests {
        ($name:ident, $priv:ty, $pub:ty, $ct_len:expr) => {
            mod $name {
                use super::*;

                #[test]
                fn roundtrip() {
                    let (pk, sk) = <$priv>::generate().unwrap();
                    let (ct, ss1) = pk.encapsulate();
                    let ss2 = sk.decapsulate(&ct).unwrap();
                    assert_eq!(ss1, ss2);
                }

                #[test]
                fn seed_roundtrip() {
                    let (pk, sk) = <$priv>::generate().unwrap();
                    let sk2 = <$priv>::from_seed(&sk.seed).unwrap();
                    let (ct, ss1) = pk.encapsulate();
                    let ss2 = sk2.decapsulate(&ct).unwrap();
                    assert_eq!(ss1, ss2);
                }

                #[test]
                fn derive_pubkey() {
                    let (pk, sk) = <$priv>::generate().unwrap();
                    assert_eq!(pk.bytes, sk.public_key().unwrap().bytes);
                }

                #[test]
                fn from_slice_rejects_bad_len() {
                    assert!(<$pub>::from_slice(&[0u8; 100]).is_err());
                    assert!(<$pub>::from_slice(&[]).is_err());
                }

                #[test]
                fn from_slice_roundtrip() {
                    let (pk, _) = <$priv>::generate().unwrap();
                    let pk2 = <$pub>::from_slice(&pk.bytes).unwrap();
                    assert_eq!(pk.bytes, pk2.bytes);
                }

                #[test]
                fn implicit_rejection() {
                    let (_, sk) = <$priv>::generate().unwrap();
                    let bad_ct = [0x42u8; $ct_len];
                    // bad ciphertext still "works", just returns deterministic garbage
                    let ss1 = sk.decapsulate(&bad_ct).unwrap();
                    let ss2 = sk.decapsulate(&bad_ct).unwrap();
                    assert_eq!(ss1, ss2);
                }

                #[test]
                fn debug_redacts_seed() {
                    let (_, sk) = <$priv>::generate().unwrap();
                    let dbg = format!("{:?}", sk);
                    assert!(dbg.contains("redacted"));
                }
            }
        };
    }

    mlkem_tests!(mlkem768, MlKem768PrivateKey, MlKem768PublicKey, 1088);
    mlkem_tests!(mlkem1024, MlKem1024PrivateKey, MlKem1024PublicKey, 1568);

    // Tests for unified API (MlKem struct)
    mod unified_api {
        use super::*;

        macro_rules! unified_tests {
            ($name:ident, $algorithm:expr, $pk_len:expr, $ct_len:expr) => {
                mod $name {
                    use super::*;

                    #[test]
                    fn roundtrip() {
                        let (pk, sk) = MlKemPrivateKey::generate($algorithm).unwrap();
                        let (ct, ss1) = pk.encapsulate();
                        let ss2 = sk.decapsulate(&ct).unwrap();
                        let ss3 = sk.clone().decapsulate(&ct).unwrap();
                        let cloned = sk.clone();
                        drop(sk);
                        let ss4 = cloned.decapsulate(&ct).unwrap();
                        assert_eq!(ss1, ss2);
                        assert_eq!(ss1, ss3);
                        assert_eq!(ss1, ss4);
                    }

                    #[test]
                    fn restored_public_key_matches_generated_key() {
                        let (generated, private) = MlKemPrivateKey::generate($algorithm).unwrap();
                        let restored =
                            MlKemPrivateKey::from_seed($algorithm, private.seed_bytes()).unwrap();
                        let public = restored.public_key().unwrap();
                        assert_eq!(generated.as_bytes(), public.as_bytes());
                        let (ciphertext, secret) = public.encapsulate();
                        assert_eq!(secret, private.decapsulate(&ciphertext).unwrap());
                        assert_eq!(format!("{secret:?}"), "MlKemSharedSecret([redacted])");
                    }

                    #[test]
                    fn key_sizes() {
                        assert_eq!($algorithm.public_key_bytes(), $pk_len);
                        assert_eq!($algorithm.ciphertext_bytes(), $ct_len);

                        let (pk, private_key) = MlKemPrivateKey::generate($algorithm).unwrap();
                        assert_eq!(pk.as_bytes().len(), $pk_len);
                        assert_eq!(private_key.seed_bytes().len(), PRIVATE_KEY_SEED_BYTES);
                        assert_eq!(pk.algorithm(), $algorithm);
                        assert_eq!(private_key.algorithm(), $algorithm);
                        let restored =
                            MlKemPrivateKey::from_seed($algorithm, private_key.seed_bytes())
                                .unwrap();
                        let parsed = MlKemPublicKey::from_slice($algorithm, pk.as_bytes()).unwrap();
                        assert_eq!(restored.algorithm(), $algorithm);
                        assert_eq!(restored.public_key().unwrap().algorithm(), $algorithm);
                        assert_eq!(parsed.algorithm(), $algorithm);

                        let (ct, ss) = pk.encapsulate();
                        assert_eq!(ct.len(), $ct_len);
                        assert_eq!(ss.as_bytes().len(), SHARED_SECRET_BYTES);
                    }

                    #[test]
                    fn invalid_public_key_length() {
                        let result = MlKemPublicKey::from_slice($algorithm, &[0u8; 100]);
                        assert!(result.is_err());
                    }

                    #[test]
                    fn invalid_ciphertext_length() {
                        let (_, sk) = MlKemPrivateKey::generate($algorithm).unwrap();
                        let result = sk.decapsulate(&[0u8; 100]);
                        assert!(result.is_err());
                    }
                }
            };
        }

        unified_tests!(mlkem768, Algorithm::MlKem768, 1184, 1088);
        unified_tests!(mlkem1024, Algorithm::MlKem1024, 1568, 1568);

        #[test]
        fn params_constants() {
            assert_eq!(Algorithm::MlKem768.public_key_bytes(), 1184);
            assert_eq!(Algorithm::MlKem768.ciphertext_bytes(), 1088);
            assert_eq!(Algorithm::MlKem1024.public_key_bytes(), 1568);
            assert_eq!(Algorithm::MlKem1024.ciphertext_bytes(), 1568);
        }
    }
}
