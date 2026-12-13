//! Public/private key processing.
//!
//! Keys have separate public and private components and support operations
//! determined by their algorithm and parameters. Use [`KeyAlgorithm`] to
//! select the exact algorithm for key generation, raw import, or DER decoding.
//! Use [`Id`] to inspect an existing key's broad algorithm family.

//! # Example
//!
//! Generate a 2048-bit RSA public/private key pair and print the public key.
//!
//! ```rust
//! use btls::rsa::Rsa;
//! use btls::pkey::PKey;
//! use std::str;
//!
//! let rsa = Rsa::generate(2048).unwrap();
//! let pkey = PKey::from_rsa(rsa).unwrap();
//!
//! let pub_key: Vec<u8> = pkey.public_key_to_pem().unwrap();
//! println!("{:?}", str::from_utf8(pub_key.as_slice()).unwrap());
//! ```

use foreign_types::{ForeignType, ForeignTypeRef};
use libc::c_int;
use openssl_macros::corresponds;
use std::fmt;
use std::mem;
use std::ptr;

use crate::dh::Dh;
use crate::dsa::Dsa;
use crate::ec::EcKey;
use crate::error::ErrorStack;
use crate::ffi;
use crate::rsa::Rsa;
use crate::util::{SecretBytes, cleanse, cleanse_on_error};
use crate::{cvt, cvt_p};

/// A tag type indicating that a key only has parameters.
pub struct Params {
    _private: (),
}

/// A tag type indicating that a key only has public components.
pub struct Public {
    _private: (),
}

/// A tag type indicating that a key has private components.
pub struct Private {
    _private: (),
}

/// An identifier of a kind of key.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Id(c_int);

impl Id {
    native_constants! {
        RSA = ffi::EVP_PKEY_RSA;
        /// RSA-PSS key type
        #[doc(alias = "RSA_PSS")]
        RSAPSS = ffi::EVP_PKEY_RSA_PSS;
        DSA = ffi::EVP_PKEY_DSA;
        DH = ffi::EVP_PKEY_DH;
        EC = ffi::EVP_PKEY_EC;
        ED25519 = ffi::EVP_PKEY_ED25519;
        X25519 = ffi::EVP_PKEY_X25519;
        ML_DSA_44 = ffi::EVP_PKEY_ML_DSA_44;
        ML_DSA_65 = ffi::EVP_PKEY_ML_DSA_65;
        ML_DSA_87 = ffi::EVP_PKEY_ML_DSA_87;
        ML_KEM_768 = ffi::EVP_PKEY_ML_KEM_768;
        ML_KEM_1024 = ffi::EVP_PKEY_ML_KEM_1024;
        SLH_DSA_SHA2_128S = ffi::EVP_PKEY_SLH_DSA_SHA2_128S;
        SLH_DSA_SHA2_128S_WITH_SHA256 = ffi::EVP_PKEY_SLH_DSA_SHA2_128S_WITH_SHA256;
        SLH_DSA_SHAKE_256F = ffi::EVP_PKEY_SLH_DSA_SHAKE_256F;
        XWING = ffi::EVP_PKEY_XWING;
    }

    /// Creates a `Id` from an integer representation.
    #[must_use = "Use the wrapper returned for the supplied native representation."]
    pub const fn from_raw(value: c_int) -> Self {
        Self(value)
    }

    /// Returns the integer representation of the `Id`.
    #[must_use = "The returned native representation is needed by the caller."]
    pub const fn as_raw(self) -> c_int {
        self.0
    }
}

/// A complete native key algorithm, including curve or RSA-PSS restrictions.
///
/// Unlike [`Id`], this selects an exact parameterization for construction.
/// Operations not implemented for an algorithm return a native error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyAlgorithm {
    /// Unrestricted RSA (generation uses 2048 bits and exponent 65537).
    Rsa,
    /// RSA-PSS restricted to SHA-256 and matching MGF1 parameters.
    RsaPssSha256,
    /// RSA-PSS restricted to SHA-384 and matching MGF1 parameters.
    RsaPssSha384,
    /// RSA-PSS restricted to SHA-512 and matching MGF1 parameters.
    RsaPssSha512,
    /// ECDSA/ECDH on P-224.
    EcP224,
    /// ECDSA/ECDH on P-256.
    EcP256,
    /// ECDSA/ECDH on P-384.
    EcP384,
    /// ECDSA/ECDH on P-521.
    EcP521,
    /// X25519 key agreement.
    X25519,
    /// Ed25519 signatures.
    Ed25519,
    /// ML-DSA-44 signatures.
    MlDsa44,
    /// ML-DSA-65 signatures.
    MlDsa65,
    /// ML-DSA-87 signatures.
    MlDsa87,
    /// ML-KEM-768 encapsulation.
    MlKem768,
    /// ML-KEM-1024 encapsulation.
    MlKem1024,
    /// SLH-DSA-SHA2-128s signatures.
    SlhDsaSha2128s,
    /// HashSLH-DSA-SHA2-128s with SHA-256 prehashing.
    SlhDsaSha2128sWithSha256,
    /// SLH-DSA-SHAKE-256f signatures.
    SlhDsaShake256f,
    /// X-Wing hybrid encapsulation; no X.509 encoding.
    XWing,
    /// Legacy DSA decoding; EVP operations are not supported.
    Dsa,
}

impl KeyAlgorithm {
    fn native(self) -> *const ffi::EVP_PKEY_ALG {
        // SAFETY: every getter returns an immutable, process-lifetime native
        // algorithm descriptor, with no caller-supplied pointer or state.
        unsafe {
            match self {
                Self::Rsa => ffi::EVP_pkey_rsa(),
                Self::RsaPssSha256 => ffi::EVP_pkey_rsa_pss_sha256(),
                Self::RsaPssSha384 => ffi::EVP_pkey_rsa_pss_sha384(),
                Self::RsaPssSha512 => ffi::EVP_pkey_rsa_pss_sha512(),
                Self::EcP224 => ffi::EVP_pkey_ec_p224(),
                Self::EcP256 => ffi::EVP_pkey_ec_p256(),
                Self::EcP384 => ffi::EVP_pkey_ec_p384(),
                Self::EcP521 => ffi::EVP_pkey_ec_p521(),
                Self::X25519 => ffi::EVP_pkey_x25519(),
                Self::Ed25519 => ffi::EVP_pkey_ed25519(),
                Self::MlDsa44 => ffi::EVP_pkey_ml_dsa_44(),
                Self::MlDsa65 => ffi::EVP_pkey_ml_dsa_65(),
                Self::MlDsa87 => ffi::EVP_pkey_ml_dsa_87(),
                Self::MlKem768 => ffi::EVP_pkey_ml_kem_768(),
                Self::MlKem1024 => ffi::EVP_pkey_ml_kem_1024(),
                Self::SlhDsaSha2128s => ffi::EVP_pkey_slh_dsa_sha2_128s(),
                Self::SlhDsaSha2128sWithSha256 => ffi::EVP_pkey_slh_dsa_sha2_128s_with_sha256(),
                Self::SlhDsaShake256f => ffi::EVP_pkey_slh_dsa_shake_256f(),
                Self::XWing => ffi::EVP_pkey_xwing(),
                Self::Dsa => ffi::EVP_pkey_dsa(),
            }
        }
    }

    fn native_list(algorithms: &[Self]) -> Result<Vec<*const ffi::EVP_PKEY_ALG>, ErrorStack> {
        if algorithms.is_empty() {
            return Err(ErrorStack::internal_error_str(
                "no permitted key algorithms",
            ));
        }
        let mut list = Vec::new();
        list.try_reserve_exact(algorithms.len())
            .map_err(ErrorStack::internal_error)?;
        list.extend(algorithms.iter().copied().map(Self::native));
        Ok(list)
    }
}

/// A trait indicating that a key has parameters.
///
/// # Safety
/// The marker must only be used for keys whose native `EVP_PKEY` contains the algorithm parameters required by parameter operations.
pub unsafe trait HasParams {}

// SAFETY: Params is constructed only by native parameter constructors.
unsafe impl HasParams for Params {}

// SAFETY: A public key carries its algorithm parameters.
unsafe impl<T> HasParams for T where T: HasPublic {}

/// A trait indicating that a key has public components.
///
/// # Safety
/// The marker must only be used for keys containing all public components needed by native public-key operations.
pub unsafe trait HasPublic {}

// SAFETY: Public marks keys constructed or decoded with public components.
unsafe impl HasPublic for Public {}

// SAFETY: HasPrivate requires both private and public components.
unsafe impl<T> HasPublic for T where T: HasPrivate {}

/// A trait indicating that a key has private components.
///
/// # Safety
/// The marker must only be used for keys containing a valid private component and the corresponding public components.
pub unsafe trait HasPrivate {}

// SAFETY: Private marks keys constructed or decoded with private components.
unsafe impl HasPrivate for Private {}

generic_foreign_type_and_impl_send_sync! {
    type CType = ffi::EVP_PKEY;
    fn drop = ffi::EVP_PKEY_free;

    /// A public or private key.
    pub struct PKey<T>;
    /// Reference to [`PKey`].
    pub struct PKeyRef<T>;
}

impl<T> ToOwned for PKeyRef<T> {
    type Owned = PKey<T>;

    fn to_owned(&self) -> PKey<T> {
        // SAFETY: the live native key supports atomic reference increments.
        // The new Rust owner receives one additional native reference.
        unsafe {
            EVP_PKEY_up_ref(self.as_ptr());
            PKey::from_ptr(self.as_ptr())
        }
    }
}

// The native raw public/private key and seed representations share a fixed
// length query and a synchronous caller-owned buffer contract.
macro_rules! raw_key_accessors {
    ($length:ident, $extract:ident, $native:ident) => {
        /// Queries the raw key representation's required byte count.
        ///
        /// # Errors
        /// The representation is unsupported or the native length is invalid.
        #[corresponds($native)]
        pub fn $length(&self) -> Result<usize, ErrorStack> {
            let mut size = 0;
            // SAFETY: this is a live key. Null output requests a length query.
            unsafe { cvt(ffi::$native(self.as_ptr(), ptr::null_mut(), &raw mut size))? };
            if size == 0 || size > isize::MAX.unsigned_abs() {
                return Err(ErrorStack::internal_error_str("invalid native key length"));
            }
            Ok(size)
        }

        /// Writes exactly the raw key representation into the output prefix.
        ///
        /// The suffix is untouched. Unsupported representations and short
        /// buffers are rejected before writing; failed native extraction
        /// cleanses the requested prefix.
        ///
        /// # Errors
        /// Unsupported representation, short buffer, or native extraction failure.
        #[corresponds($native)]
        pub fn $extract<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], ErrorStack> {
            let width = self.$length()?;
            let output = out
                .get_mut(..width)
                .ok_or_else(|| ErrorStack::internal_error_str("raw key output buffer too small"))?;
            let mut size = width;
            // SAFETY: the live key is immutably borrowed, and the exclusive
            // output prefix has the exact queried native representation width.
            let result = unsafe {
                cvt(ffi::$native(
                    self.as_ptr(),
                    output.as_mut_ptr(),
                    &raw mut size,
                ))
            };
            cleanse_on_error(result, output)?;
            if size != width {
                cleanse(output);
                return Err(ErrorStack::internal_error_str(
                    "inconsistent native key length",
                ));
            }
            Ok(output)
        }
    };
}

impl<T> PKeyRef<T> {
    /// Returns an owned reference to the unrestricted RSA key.
    ///
    /// # Errors
    /// The key is not unrestricted RSA. RSA-PSS keys must retain their EVP
    /// restrictions and cannot be extracted as a general-purpose RSA key.
    #[corresponds(EVP_PKEY_get1_RSA)]
    pub fn rsa(&self) -> Result<Rsa<T>, ErrorStack> {
        if self.id() == Id::RSAPSS {
            return Err(ErrorStack::internal_error_str(
                "RSA-PSS restrictions must be retained",
            ));
        }
        // SAFETY: the live native key stays borrowed during extraction;
        // get1 returns a separate owned reference or null for a type mismatch.
        unsafe {
            let rsa = cvt_p(ffi::EVP_PKEY_get1_RSA(self.as_ptr()))?;
            Ok(Rsa::from_ptr(rsa))
        }
    }

    /// Returns a copy of the internal DSA key.
    #[corresponds(EVP_PKEY_get1_DSA)]
    pub fn dsa(&self) -> Result<Dsa<T>, ErrorStack> {
        // SAFETY: the live native key stays borrowed during extraction;
        // get1 returns a separate owned reference or null for a type mismatch.
        unsafe {
            let dsa = cvt_p(ffi::EVP_PKEY_get1_DSA(self.as_ptr()))?;
            Ok(Dsa::from_ptr(dsa))
        }
    }

    /// Returns a copy of the internal DH key.
    #[corresponds(EVP_PKEY_get1_DH)]
    pub fn dh(&self) -> Result<Dh<T>, ErrorStack> {
        // SAFETY: the live native key stays borrowed during extraction;
        // get1 returns a separate owned reference or null for a type mismatch.
        unsafe {
            let dh = cvt_p(ffi::EVP_PKEY_get1_DH(self.as_ptr()))?;
            Ok(Dh::from_ptr(dh))
        }
    }

    /// Returns a copy of the internal elliptic curve key.
    #[corresponds(EVP_PKEY_get1_EC_KEY)]
    pub fn ec_key(&self) -> Result<EcKey<T>, ErrorStack> {
        // SAFETY: the live native key stays borrowed during extraction;
        // get1 returns a separate owned reference or null for a type mismatch.
        unsafe {
            let ec_key = cvt_p(ffi::EVP_PKEY_get1_EC_KEY(self.as_ptr()))?;
            Ok(EcKey::from_ptr(ec_key))
        }
    }

    /// Returns the `Id` that represents the type of this key.
    #[corresponds(EVP_PKEY_id)]
    #[must_use = "Use the returned algorithm or parameter identity when selecting or reporting cryptographic settings."]
    pub fn id(&self) -> Id {
        // SAFETY: the native descriptor is borrowed and remains live.
        unsafe { Id::from_raw(ffi::EVP_PKEY_id(self.as_ptr())) }
    }

    /// Returns the native algorithm-specific key size in bytes.
    /// This is not a signature capacity for algorithms which cannot sign.
    /// For an initialized signer, use its signature capacity instead.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported, missing, or invalid key type.
    #[corresponds(EVP_PKEY_size)]
    pub fn key_size_bytes(&self) -> Result<usize, ErrorStack> {
        // SAFETY: the borrowed native key remains valid throughout the query.
        let size = unsafe { ffi::EVP_PKEY_size(self.as_ptr()) };
        usize::try_from(size)
            .ok()
            .filter(|&size| size > 0)
            .ok_or_else(|| ErrorStack::internal_error_str("no native key size"))
    }
}

impl<T> PKeyRef<T>
where
    T: HasPublic,
{
    to_pem! {
        /// Serializes the public key into a PEM-encoded SubjectPublicKeyInfo structure.
        ///
        /// The output will have a header of `-----BEGIN PUBLIC KEY-----`.
        #[corresponds(PEM_write_bio_PUBKEY)]
        public_key_to_pem,
        ffi::PEM_write_bio_PUBKEY
    }

    to_der! {
        /// Serializes the public key into a DER-encoded SubjectPublicKeyInfo structure.
        #[corresponds(i2d_PUBKEY)]
        public_key_to_der,
        ffi::i2d_PUBKEY
    }

    /// Returns the native algorithm-specific public-key size in bits.
    /// For RSA this is the modulus length, for EC the group-order length.
    /// This does not measure cryptographic security strength.
    ///
    /// # Errors
    ///
    /// Returns an error if the key has no supported size or its native size is invalid.
    #[corresponds(EVP_PKEY_bits)]
    pub fn bits(&self) -> Result<u32, ErrorStack> {
        // SAFETY: the borrowed native key remains valid throughout the query.
        let bits = unsafe { ffi::EVP_PKEY_bits(self.as_ptr()) };
        u32::try_from(bits)
            .ok()
            .filter(|&bits| bits > 0)
            .ok_or_else(|| ErrorStack::internal_error_str("no native public-key size"))
    }

    /// Creates an independent public-only key, preserving the algorithm
    /// and its parameters. No private material or DER roundtrip is required.
    ///
    /// # Errors
    /// The algorithm does not support public-key copying or native allocation fails.
    #[corresponds(EVP_PKEY_copy_public)]
    pub fn copy_public_key(&self) -> Result<PKey<Public>, ErrorStack> {
        // SAFETY: the source key is live and immutable; the native operation
        // returns an independently owned public-only key or null.
        unsafe { cvt_p(ffi::EVP_PKEY_copy_public(self.as_ptr())).map(|key| PKey::from_ptr(key)) }
    }

    /// Compares the public component of this key with another.
    #[must_use = "Use this predicate to decide how to handle the current value or connection."]
    pub fn public_eq<U>(&self, other: &PKeyRef<U>) -> bool
    where
        U: HasPublic,
    {
        // SAFETY: both keys remain immutably borrowed. Native comparison
        // returns one only for identical public components.
        unsafe { ffi::EVP_PKEY_cmp(self.as_ptr(), other.as_ptr()) == 1 }
    }

    raw_key_accessors!(
        raw_public_key_len,
        raw_public_key,
        EVP_PKEY_get_raw_public_key
    );
}

impl<T> PKeyRef<T>
where
    T: HasPrivate,
{
    private_key_to_pem! {
        /// Serializes the private key to a PEM-encoded PKCS#8 PrivateKeyInfo structure.
        ///
        /// The output will have a header of `-----BEGIN PRIVATE KEY-----`.
        #[corresponds(PEM_write_bio_PKCS8PrivateKey)]
        private_key_to_pem_pkcs8,
        /// Serializes the private key to a PEM-encoded PKCS#8 EncryptedPrivateKeyInfo structure.
        ///
        /// The output will have a header of `-----BEGIN ENCRYPTED PRIVATE KEY-----`.
        #[corresponds(PEM_write_bio_PKCS8PrivateKey)]
        private_key_to_pem_pkcs8_passphrase,
        ffi::PEM_write_bio_PKCS8PrivateKey
    }

    to_der! {
        secret,
        /// Serializes the private key to a DER-encoded key type specific format.
        #[corresponds(i2d_PrivateKey)]
        private_key_to_der,
        ffi::i2d_PrivateKey
    }

    // This isn't actually PEM output, but `i2d_PKCS8PrivateKey_bio` is documented to be
    // "identical to the corresponding PEM function", and it's declared in pem.h.
    private_key_to_pem! {
        /// Serializes the private key to a DER-encoded PKCS#8 PrivateKeyInfo structure.
        #[corresponds(i2d_PKCS8PrivateKey_bio)]
        private_key_to_der_pkcs8,
        /// Serializes the private key to a DER-encoded PKCS#8 EncryptedPrivateKeyInfo structure.
        #[corresponds(i2d_PKCS8PrivateKey_bio)]
        private_key_to_der_pkcs8_passphrase,
        ffi::i2d_PKCS8PrivateKey_bio
    }

    raw_key_accessors!(
        raw_private_key_len,
        raw_private_key,
        EVP_PKEY_get_raw_private_key
    );

    raw_key_accessors!(private_seed_len, private_seed, EVP_PKEY_get_private_seed);
}

impl<T> fmt::Debug for PKey<T> {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        let alg = match self.id() {
            Id::RSA => "RSA",
            Id::RSAPSS => "RSAPSS",
            Id::DSA => "DSA",
            Id::DH => "DH",
            Id::EC => "EC",
            Id::ED25519 => "Ed25519",
            Id::X25519 => "X25519",
            Id::ML_DSA_44 => "ML-DSA-44",
            Id::ML_DSA_65 => "ML-DSA-65",
            Id::ML_DSA_87 => "ML-DSA-87",
            Id::ML_KEM_768 => "ML-KEM-768",
            Id::ML_KEM_1024 => "ML-KEM-1024",
            Id::SLH_DSA_SHA2_128S => "SLH-DSA-SHA2-128s",
            Id::SLH_DSA_SHA2_128S_WITH_SHA256 => "HashSLH-DSA-SHA2-128s",
            Id::SLH_DSA_SHAKE_256F => "SLH-DSA-SHAKE-256f",
            Id::XWING => "X-Wing",
            _ => "unknown",
        };
        fmt.debug_struct("PKey").field("algorithm", &alg).finish()
    }
}

impl<T> Clone for PKey<T> {
    fn clone(&self) -> Self {
        PKeyRef::to_owned(self)
    }
}

type NativeDerDecoder = unsafe extern "C" fn(
    *const u8,
    usize,
    *const *const ffi::EVP_PKEY_ALG,
    usize,
) -> *mut ffi::EVP_PKEY;

type NativeRawDecoder =
    unsafe extern "C" fn(*const ffi::EVP_PKEY_ALG, *const u8, usize) -> *mut ffi::EVP_PKEY;

impl<T> PKey<T> {
    /// # Safety
    /// The decoder must return a newly owned key with components matching
    /// the marker T, or null; it must not retain its input pointers.
    unsafe fn decode_der(
        der: &[u8],
        algorithms: &[KeyAlgorithm],
        decode: NativeDerDecoder,
    ) -> Result<Self, ErrorStack> {
        ffi::init();
        let algorithms = KeyAlgorithm::native_list(algorithms)?;
        // SAFETY: the decoder contract is supplied by the caller. The full
        // input and descriptor array are live and readable for this call.
        unsafe {
            cvt_p(decode(
                der.as_ptr(),
                der.len(),
                algorithms.as_ptr(),
                algorithms.len(),
            ))
            .map(|key| Self::from_ptr(key))
        }
    }

    /// # Safety
    /// The decoder must return a newly owned key with components matching
    /// the marker T, or null; it must not retain its input pointers.
    unsafe fn decode_raw(
        bytes: &[u8],
        algorithm: KeyAlgorithm,
        decode: NativeRawDecoder,
    ) -> Result<Self, ErrorStack> {
        ffi::init();
        // SAFETY: the decoder contract is supplied by the caller. The
        // descriptor is process-lifetime and the input is live and readable.
        unsafe {
            cvt_p(decode(algorithm.native(), bytes.as_ptr(), bytes.len()))
                .map(|key| Self::from_ptr(key))
        }
    }

    /// Takes ownership of a native algorithm-specific key.
    ///
    /// # Safety
    /// The caller must match the key's concrete native type and marker `T` to
    /// the native EVP key id. Assignment consumes the key only on success.
    unsafe fn assign_native<K: ForeignType>(key: K, id: Id) -> Result<Self, ErrorStack> {
        // SAFETY: the caller establishes the native type and key marker.
        // Keep both owners alive until assignment succeeds; errors release
        // both allocations, and success transfers exactly one key reference.
        unsafe {
            let pkey = Self::from_ptr(cvt_p(ffi::EVP_PKEY_new())?);
            cvt(ffi::EVP_PKEY_assign(
                pkey.0,
                id.as_raw(),
                key.as_ptr().cast(),
            ))?;
            mem::forget(key);
            Ok(pkey)
        }
    }

    /// Creates a new `PKey` containing an RSA key.
    #[corresponds(EVP_PKEY_assign_RSA)]
    pub fn from_rsa(rsa: Rsa<T>) -> Result<Self, ErrorStack> {
        // SAFETY: RSA matches the native RSA id and retains marker T.
        unsafe { Self::assign_native(rsa, Id::RSA) }
    }

    /// Creates a new `PKey` containing an elliptic curve key.
    #[corresponds(EVP_PKEY_assign_EC_KEY)]
    pub fn from_ec_key(ec_key: EcKey<T>) -> Result<Self, ErrorStack> {
        // SAFETY: EC matches the native EC id and retains marker T.
        unsafe { Self::assign_native(ec_key, Id::EC) }
    }
}

impl PKey<Private> {
    /// Generates a private key for the specified algorithm and parameters.
    /// RSA uses the native 2048-bit default; for custom RSA sizes use
    /// [`Rsa::generate`].
    ///
    /// # Errors
    /// The algorithm does not implement key generation, or native generation fails.
    #[corresponds(EVP_PKEY_generate_from_alg)]
    pub fn generate(algorithm: KeyAlgorithm) -> Result<Self, ErrorStack> {
        ffi::init();
        // SAFETY: the descriptor is immutable and process-lifetime. The
        // function returns a newly owned private key or null.
        unsafe {
            cvt_p(ffi::EVP_PKEY_generate_from_alg(algorithm.native()))
                .map(|key| Self::from_ptr(key))
        }
    }

    /// Imports a private key in its algorithm-specific raw representation.
    /// Seed-based formats (such as ML-DSA) use [`Self::private_key_from_seed`].
    ///
    /// # Errors
    /// Unsupported representation, invalid key bytes, or native allocation failure.
    #[corresponds(EVP_PKEY_from_raw_private_key)]
    pub fn private_key_from_raw_bytes(
        bytes: &[u8],
        algorithm: KeyAlgorithm,
    ) -> Result<Self, ErrorStack> {
        // SAFETY: this native import returns an owned private key.
        unsafe { Self::decode_raw(bytes, algorithm, ffi::EVP_PKEY_from_raw_private_key) }
    }

    /// Imports a private key from its algorithm-defined seed representation.
    ///
    /// # Errors
    /// Unsupported seed format, invalid seed length, or native allocation failure.
    #[corresponds(EVP_PKEY_from_private_seed)]
    pub fn private_key_from_seed(seed: &[u8], algorithm: KeyAlgorithm) -> Result<Self, ErrorStack> {
        // SAFETY: this native import returns an owned private key.
        unsafe { Self::decode_raw(seed, algorithm, ffi::EVP_PKEY_from_private_seed) }
    }

    private_key_from_pem! {
        /// Deserializes a private key from a PEM-encoded key type specific format.
        #[corresponds(PEM_read_bio_PrivateKey)]
        private_key_from_pem,

        /// Deserializes a private key from a PEM-encoded encrypted key type specific format.
        #[corresponds(PEM_read_bio_PrivateKey)]
        private_key_from_pem_passphrase,

        /// Deserializes a private key from a PEM-encoded encrypted key type specific format.
        ///
        /// The callback should fill the password into the provided buffer and return its length.
        #[corresponds(PEM_read_bio_PrivateKey)]
        private_key_from_pem_callback,
        PKey<Private>,
        ffi::PEM_read_bio_PrivateKey
    }

    from_der! {
        /// Decodes a DER-encoded private key.
        ///
        /// This function detects the underlying format using the native default
        /// algorithms. It supports unencrypted PKCS#8 and algorithm-specific
        /// formats. For explicit algorithm restrictions on PKCS#8, use
        /// [`Self::private_key_from_pkcs8`].
        #[corresponds(d2i_AutoPrivateKey)]
        private_key_from_der,
        PKey<Private>,
        ffi::d2i_AutoPrivateKey,
        ::libc::c_long
    }

    /// Decodes an entire DER-encoded, unencrypted PKCS#8 PrivateKeyInfo.
    /// Only the specified algorithms and parameters are permitted.
    /// Applications must still enforce their desired RSA size limits.
    ///
    /// # Errors
    /// The allowlist is empty, the key is not permitted, the encoding is
    /// invalid or has trailing data, or native decoding fails.
    #[corresponds(EVP_PKEY_from_private_key_info)]
    pub fn private_key_from_pkcs8(
        der: &[u8],
        algorithms: &[KeyAlgorithm],
    ) -> Result<Self, ErrorStack> {
        // SAFETY: the native PrivateKeyInfo decoder returns an owned private key.
        unsafe { Self::decode_der(der, algorithms, ffi::EVP_PKEY_from_private_key_info) }
    }

    /// Decodes encrypted PKCS#8 with the supplied password callback and
    /// exact algorithm allowlist. The callback runs in Rust and writes into
    /// a zeroizing buffer of the native PEM password capacity.
    ///
    /// # Errors
    /// Invalid callback length, callback failure, disallowed algorithm,
    /// malformed or trailing DER data, or decryption failure.
    pub fn private_key_from_pkcs8_callback<F>(
        der: &[u8],
        algorithms: &[KeyAlgorithm],
        callback: F,
    ) -> Result<Self, ErrorStack>
    where
        F: FnOnce(&mut [u8]) -> Result<usize, ErrorStack>,
    {
        let mut password = SecretBytes::zeroed(ffi::PEM_BUFSIZE as _)?;
        let len = callback(&mut password)?;
        let password = password.get(..len).ok_or_else(|| {
            ErrorStack::internal_error_str("password callback returned an invalid length")
        })?;
        Self::private_key_from_pkcs8_passphrase(der, password, algorithms)
    }

    /// Decodes exactly one encrypted PKCS#8 PrivateKeyInfo using the supplied
    /// length-delimited password and exact algorithm allowlist.
    ///
    /// The password may include embedded NUL bytes. Unlike the native PEM
    /// callback, direct input does not impose a fixed password buffer size.
    ///
    /// # Errors
    /// An empty allowlist, disallowed algorithm, malformed or trailing DER
    /// data, decryption failure, or native allocation failure.
    #[corresponds(PKCS8_from_encrypted_private_key_info)]
    pub fn private_key_from_pkcs8_passphrase(
        der: &[u8],
        passphrase: &[u8],
        algorithms: &[KeyAlgorithm],
    ) -> Result<Self, ErrorStack> {
        ffi::init();
        let algorithms = KeyAlgorithm::native_list(algorithms)?;
        // SAFETY: all byte slices and the array of immutable native algorithm
        // descriptors stay live for the complete synchronous decrypt/decode.
        unsafe {
            cvt_p(ffi::PKCS8_from_encrypted_private_key_info(
                der.as_ptr(),
                der.len(),
                passphrase.as_ptr().cast(),
                passphrase.len(),
                algorithms.as_ptr(),
                algorithms.len(),
            ))
            .map(|key| Self::from_ptr(key))
        }
    }
}

impl PKey<Public> {
    /// Constructs a raw public key for a native raw-key algorithm.
    ///
    /// # Errors
    /// The algorithm or key bytes are not supported.
    #[corresponds(EVP_PKEY_from_raw_public_key)]
    pub fn public_key_from_raw_bytes(
        bytes: &[u8],
        algorithm: KeyAlgorithm,
    ) -> Result<Self, ErrorStack> {
        // SAFETY: this native import returns an owned public-only key.
        unsafe { Self::decode_raw(bytes, algorithm, ffi::EVP_PKEY_from_raw_public_key) }
    }

    from_pem! {
        /// Decodes a PEM-encoded SubjectPublicKeyInfo structure.
        ///
        /// The input should have a header of `-----BEGIN PUBLIC KEY-----`.
        /// This uses the native default algorithms. For explicit algorithm
        /// restrictions on DER SubjectPublicKeyInfo, use [`Self::public_key_from_der`].
        #[corresponds(PEM_read_bio_PUBKEY)]
        public_key_from_pem,
        PKey<Public>,
        ffi::PEM_read_bio_PUBKEY
    }

    /// Decodes an entire DER-encoded SubjectPublicKeyInfo, allowing only
    /// the specified algorithms and parameters. Applications must still
    /// enforce their desired RSA size limits.
    ///
    /// # Errors
    /// The allowlist is empty, the key is not permitted, the encoding is
    /// invalid or has trailing data, or native decoding fails.
    #[corresponds(EVP_PKEY_from_subject_public_key_info)]
    pub fn public_key_from_der(
        der: &[u8],
        algorithms: &[KeyAlgorithm],
    ) -> Result<Self, ErrorStack> {
        // SAFETY: the native SubjectPublicKeyInfo decoder returns an owned public-only key.
        unsafe { Self::decode_der(der, algorithms, ffi::EVP_PKEY_from_subject_public_key_info) }
    }
}

use crate::ffi::EVP_PKEY_up_ref;

#[cfg(test)]
mod tests {
    use hex::FromHex as _;

    use crate::derive::Deriver;
    use crate::ec::EcKey;
    use crate::nid::Nid;
    use crate::rsa::Rsa;
    use crate::symm::Cipher;

    use super::*;

    #[test]
    fn test_to_password() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let pem = pkey
            .private_key_to_pem_pkcs8_passphrase(Cipher::aes_128_cbc(), b"foobar")
            .unwrap();
        PKey::private_key_from_pem_passphrase(&pem, b"foobar").unwrap();
        assert!(PKey::private_key_from_pem_passphrase(&pem, b"fizzbuzz").is_err());
    }

    #[test]
    fn binary_and_empty_pkcs8_passwords() {
        let key = PKey::private_key_from_pem(include_bytes!("../test/key.pem")).unwrap();
        for password in [&b"before\0after"[..], &b""[..]] {
            let pem = key
                .private_key_to_pem_pkcs8_passphrase(Cipher::aes_128_cbc(), password)
                .unwrap();
            let der = key
                .private_key_to_der_pkcs8_passphrase(Cipher::aes_128_cbc(), password)
                .unwrap();
            let from_pem = PKey::private_key_from_pem_passphrase(&pem, password).unwrap();
            let from_der =
                PKey::private_key_from_pkcs8_passphrase(&der, password, &[KeyAlgorithm::Rsa])
                    .unwrap();
            assert!(from_pem.public_eq(&key));
            assert!(from_der.public_eq(&key));
            let mut trailing = der.clone();
            trailing.push(0);
            assert!(
                PKey::private_key_from_pkcs8_passphrase(&trailing, password, &[KeyAlgorithm::Rsa])
                    .is_err()
            );
            for error in [
                PKey::private_key_from_pem_callback(&pem, |_| {
                    Err(ErrorStack::internal_error_str("refused password"))
                })
                .unwrap_err(),
                PKey::private_key_from_pkcs8_callback(&der, &[KeyAlgorithm::Rsa], |_| {
                    Err(ErrorStack::internal_error_str("refused password"))
                })
                .unwrap_err(),
            ] {
                assert_eq!(error.to_string(), "[refused password]");
            }
            assert!(PKey::private_key_from_pem_callback(&pem, |out| Ok(out.len() + 1)).is_err());
            assert!(
                PKey::private_key_from_pkcs8_callback(&der, &[KeyAlgorithm::Rsa], |out| Ok(out
                    .len()
                    + 1))
                .is_err()
            );
            let panic = std::panic::catch_unwind(|| {
                let _ = PKey::private_key_from_pkcs8_callback(&der, &[KeyAlgorithm::Rsa], |_| {
                    panic!("password callback panic")
                });
            });
            assert!(panic.is_err());
        }
    }

    #[test]
    fn test_unencrypted_pkcs8() {
        let key = include_bytes!("../test/pkcs8-nocrypt.der");
        let parsed = PKey::private_key_from_pkcs8(key, &[KeyAlgorithm::Rsa]).unwrap();
        assert!(parsed.key_size_bytes().is_ok());
        assert!(parsed.bits().unwrap() > 0);
        let mut trailing = key.to_vec();
        trailing.push(0);
        assert!(PKey::private_key_from_pkcs8(&trailing, &[KeyAlgorithm::Rsa]).is_err());
    }

    #[test]
    fn test_encrypted_pkcs8_passphrase() {
        let key = include_bytes!("../test/pkcs8.der");
        PKey::private_key_from_pkcs8_passphrase(key, b"mypass", &[KeyAlgorithm::Rsa]).unwrap();
    }

    #[test]
    fn encrypted_pkcs8_uses_exact_algorithm_allowlist() {
        let key = PKey::generate(KeyAlgorithm::EcP384).unwrap();
        let password = b"binary\0password";
        let der = key
            .private_key_to_der_pkcs8_passphrase(Cipher::aes_128_cbc(), password)
            .unwrap();
        for denied in [
            &[][..],
            &[KeyAlgorithm::EcP256][..],
            &[KeyAlgorithm::Rsa][..],
        ] {
            assert!(PKey::private_key_from_pkcs8_passphrase(&der, password, denied).is_err());
        }
        let allowed = [KeyAlgorithm::EcP384];
        assert!(
            PKey::private_key_from_pkcs8_passphrase(&der, password, &allowed)
                .unwrap()
                .public_eq(&key)
        );
        assert!(PKey::private_key_from_pkcs8_passphrase(&der, b"wrong", &allowed).is_err());
    }

    #[test]
    fn encrypted_pkcs8_rejects_trailing_decrypted_plaintext() {
        // PBES2/AES-128-CBC with PBKDF2-HMAC-SHA256 (2048 iterations),
        // encrypting the existing pkcs8-nocrypt.der fixture followed by a NUL.
        let der = include_bytes!("../test/pkcs8-trailing-plaintext.der");
        assert!(
            PKey::private_key_from_pkcs8_passphrase(der, b"test-framing", &[KeyAlgorithm::Rsa],)
                .is_err()
        );
    }

    #[test]
    fn test_encrypted_pkcs8_callback() {
        let mut password_queried = false;
        let key = include_bytes!("../test/pkcs8.der");
        PKey::private_key_from_pkcs8_callback(key, &[KeyAlgorithm::Rsa], |password| {
            password_queried = true;
            password[..6].copy_from_slice(b"mypass");
            Ok(6)
        })
        .unwrap();
        assert!(password_queried);
    }

    #[test]
    fn public_pem_framing_preserves_existing_native_output() {
        let bad = include_bytes!("../test/spki-trailing.pem");
        let good = include_bytes!("../test/key.pem.pub");
        assert!(PKey::public_key_from_pem(bad).is_err());
        let original = PKey::public_key_from_pem(good).unwrap();
        let bio = crate::bio::MemBioSlice::new(bad).unwrap();
        let original_ptr = original.into_ptr();
        let mut output = original_ptr;
        // SAFETY: the live BIO and owned output slot are passed to the
        // native reader, which may replace the object on success.
        let result = unsafe {
            ffi::PEM_read_bio_PUBKEY(bio.as_ptr(), &raw mut output, None, ptr::null_mut())
        };
        // SAFETY: a non-null output slot owns the remaining native reference.
        // Reclaim it even if the native implementation accepted invalid data.
        let owner = if output.is_null() {
            None
        } else {
            // SAFETY: the non-null output slot transfers one owned reference.
            Some(unsafe { PKey::<Public>::from_ptr(output) })
        };
        assert!(result.is_null());
        assert_eq!(output, original_ptr);
        drop(owner);
        let _ = ErrorStack::get();
    }

    #[test]
    fn private_pem_rejects_trailing_decoded_bytes() {
        let key = PKey::generate(KeyAlgorithm::EcP256).unwrap();
        let password = b"fixture-password";
        let pkcs8 = key.private_key_to_der_pkcs8().unwrap();
        let sec1 = key.private_key_to_der().unwrap();
        let encrypted = key
            .private_key_to_der_pkcs8_passphrase(Cipher::aes_128_cbc(), password)
            .unwrap();
        for (label, bytes) in [
            (c"PRIVATE KEY", pkcs8.as_ref()),
            (c"EC PRIVATE KEY", sec1.as_ref()),
            (c"ENCRYPTED PRIVATE KEY", encrypted.as_slice()),
        ] {
            for trailing in [false, true] {
                let mut der = SecretBytes::zeroed(bytes.len() + usize::from(trailing)).unwrap();
                der[..bytes.len()].copy_from_slice(bytes);
                let bio = crate::bio::MemBio::new().unwrap();
                assert!(
                    // SAFETY: The live BIO, NUL-terminated label/header and initialized DER bytes remain valid for the synchronous PEM writer.
                    unsafe {
                        ffi::PEM_write_bio(
                            bio.as_ptr(),
                            label.as_ptr(),
                            c"".as_ptr(),
                            der.as_ptr(),
                            crate::try_int(der.len()).unwrap(),
                        )
                    } > 0
                );
                let parsed =
                    PKey::private_key_from_pem_passphrase(bio.get_buf().unwrap(), password);
                if trailing {
                    assert!(parsed.is_err());
                } else {
                    assert!(parsed.unwrap().public_eq(&key));
                }
            }
        }
    }

    #[test]
    fn test_private_key_from_pem() {
        let key = include_bytes!("../test/key.pem");
        PKey::private_key_from_pem(key).unwrap();
    }

    #[test]
    fn test_public_key_from_pem() {
        let key = include_bytes!("../test/key.pem.pub");
        PKey::public_key_from_pem(key).unwrap();
    }

    #[test]
    fn test_public_key_from_der() {
        let key = include_bytes!("../test/key.der.pub");
        PKey::public_key_from_der(key, &[KeyAlgorithm::Rsa]).unwrap();
    }

    #[test]
    fn sec1_private_key_without_optional_public_point() {
        let der = include_bytes!("../test/sec1-no-public.der");
        let original = PKey::private_key_from_pem(include_bytes!("../test/ecdsa-key.pem")).unwrap();
        let parsed = PKey::private_key_from_der(der).unwrap();
        assert_eq!(parsed.id(), Id::EC);
        assert!(parsed.public_eq(&original));

        let mut trailing = SecretBytes::zeroed(der.len() + 1).unwrap();
        trailing[..der.len()].copy_from_slice(der);
        assert!(PKey::private_key_from_der(&trailing).is_err());
    }

    #[test]
    fn test_private_key_from_der() {
        let key = include_bytes!("../test/key.der");
        PKey::private_key_from_der(key).unwrap();
    }

    #[test]
    fn test_pem() {
        let key = include_bytes!("../test/key.pem");
        let key = PKey::private_key_from_pem(key).unwrap();

        let priv_key = key.private_key_to_pem_pkcs8().unwrap();
        let pub_key = key.public_key_to_pem().unwrap();

        // As a super-simple verification, just check that the buffers contain
        // the `PRIVATE KEY` or `PUBLIC KEY` strings.
        assert!(priv_key.windows(11).any(|s| s == b"PRIVATE KEY"));
        assert!(pub_key.windows(10).any(|s| s == b"PUBLIC KEY"));
    }

    #[test]
    fn test_der_pkcs8() {
        let key = include_bytes!("../test/key.der");
        let key = PKey::private_key_from_der(key).unwrap();

        let priv_key = key.private_key_to_der_pkcs8().unwrap();

        // Check that this has the correct PKCS#8 version number and algorithm.
        assert_eq!(hex::encode(&priv_key[4..=6]), "020100"); // Version 0
        assert_eq!(hex::encode(&priv_key[9..=19]), "06092a864886f70d010101"); // Algorithm RSA/PKCS#1
    }

    #[test]
    fn test_rsa_accessor() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let retained = pkey.rsa().unwrap();
        assert_eq!(pkey.id(), Id::RSA);
        assert!(pkey.dsa().is_err());
        let public = pkey.public_key_to_der().unwrap();
        drop(pkey);
        let rebuilt = PKey::from_rsa(retained).unwrap();
        assert_eq!(rebuilt.public_key_to_der().unwrap(), public);
    }

    #[test]
    fn test_ec_key_accessor() {
        let params = EcKey::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let pkey = PKey::from_ec_key(params).unwrap();
        pkey.ec_key().unwrap();
        assert_eq!(pkey.id(), Id::EC);
        assert!(pkey.rsa().is_err());

        let group = crate::ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec_key).unwrap();
        let retained = pkey.ec_key().unwrap();
        assert_eq!(pkey.id(), Id::EC);
        assert!(pkey.rsa().is_err());
        let public = pkey.public_key_to_der().unwrap();
        drop(pkey);
        let rebuilt = PKey::from_ec_key(retained).unwrap();
        assert_eq!(rebuilt.public_key_to_der().unwrap(), public);
    }

    #[test]
    fn raw_key_output_prefix_and_preflight() {
        let key = PKey::generate(KeyAlgorithm::Ed25519).unwrap();
        let mut private = SecretBytes::zeroed(40).unwrap();
        private.fill(0xa5);
        assert_eq!(key.raw_private_key(&mut private).unwrap().len(), 32);
        assert_eq!(&private[32..], &[0xa5; 8]);
        let mut short = [0xa5; 31];
        assert!(key.raw_private_key(&mut short).is_err());
        assert_eq!(short, [0xa5; 31]);

        let mut public = [0xa5; 40];
        assert_eq!(key.raw_public_key(&mut public).unwrap().len(), 32);
        assert_eq!(&public[32..], &[0xa5; 8]);
        assert!(key.raw_public_key(&mut short).is_err());
        assert_eq!(short, [0xa5; 31]);

        let rsa = PKey::generate(KeyAlgorithm::Rsa).unwrap();
        let mut unsupported = [0xa5; 40];
        assert!(rsa.raw_private_key(&mut unsupported).is_err());
        assert_eq!(unsupported, [0xa5; 40]);
        assert!(rsa.private_seed(&mut unsupported).is_err());
        assert_eq!(unsupported, [0xa5; 40]);
    }

    #[test]
    fn test_raw_accessors() {
        const ED25519_PRIVATE_KEY_DER: &str = concat!(
            "302e020100300506032b6570042204207c8c6497f9960d5595d7815f550569e5",
            "f77764ac97e63e339aaa68cc1512b683"
        );
        let pkey =
            PKey::private_key_from_der(&Vec::from_hex(ED25519_PRIVATE_KEY_DER).unwrap()).unwrap();
        assert_eq!(pkey.id(), Id::ED25519);

        let priv_len = pkey.raw_private_key_len().unwrap();
        assert_eq!(priv_len, 32);
        let mut raw_private_key_buf = [0; 40];
        let raw_private_key = pkey.raw_private_key(&mut raw_private_key_buf).unwrap();
        assert_eq!(raw_private_key.len(), 32);
        assert_ne!(raw_private_key, [0; 32]);
        pkey.raw_private_key(&mut [0; 5])
            .expect_err("buffer too small");

        let pub_len = pkey.raw_public_key_len().unwrap();
        assert_eq!(pub_len, 32);
        let mut raw_public_key_buf = [0; 40];
        let raw_public_key = pkey.raw_public_key(&mut raw_public_key_buf).unwrap();
        assert_eq!(raw_public_key.len(), 32);
        assert_ne!(raw_public_key, [0; 32]);
        assert_ne!(raw_public_key, raw_private_key);
        pkey.raw_public_key(&mut [0; 5])
            .expect_err("buffer too small");
    }

    #[test]
    fn test_generate_x25519() {
        let key = PKey::generate(KeyAlgorithm::X25519).unwrap();
        assert_eq!(key.id(), Id::X25519);

        let mut pubkey = [0u8; 32];
        assert_eq!(key.raw_public_key(&mut pubkey).unwrap().len(), 32);
    }

    #[test]
    fn test_generate_x25519_derivation() {
        let alice = PKey::generate(KeyAlgorithm::X25519).unwrap();
        let bob = PKey::generate(KeyAlgorithm::X25519).unwrap();

        let mut alice_deriver = Deriver::new(&alice, &bob).unwrap();
        let shared_alice = alice_deriver.derive_owned().unwrap();

        let mut bob_deriver = Deriver::new(&bob, &alice).unwrap();
        let shared_bob = bob_deriver.derive_owned().unwrap();

        assert!(!shared_alice.is_empty());
        assert_eq!(shared_alice.as_ref(), shared_bob.as_ref());
    }

    #[test]
    fn algorithm_scoped_key_decoding_and_raw_roundtrip() {
        for algorithm in [KeyAlgorithm::EcP256, KeyAlgorithm::EcP384] {
            let key = PKey::generate(algorithm).unwrap();
            let public = key.public_key_to_der().unwrap();
            let private = key.private_key_to_der_pkcs8().unwrap();
            for permitted in [
                &[algorithm][..],
                &[KeyAlgorithm::EcP256, KeyAlgorithm::EcP384][..],
            ] {
                assert!(
                    PKey::public_key_from_der(&public, permitted)
                        .unwrap()
                        .public_eq(&key)
                );
                assert!(
                    PKey::private_key_from_pkcs8(&private, permitted)
                        .unwrap()
                        .public_eq(&key)
                );
            }
            let wrong = if algorithm == KeyAlgorithm::EcP256 {
                KeyAlgorithm::EcP384
            } else {
                KeyAlgorithm::EcP256
            };
            for denied in [&[][..], &[wrong][..]] {
                assert!(PKey::public_key_from_der(&public, denied).is_err());
                assert!(PKey::private_key_from_pkcs8(&private, denied).is_err());
            }
            let mut trailing = public;
            trailing.push(0);
            assert!(PKey::public_key_from_der(&trailing, &[algorithm]).is_err());
        }

        for algorithm in [KeyAlgorithm::Ed25519, KeyAlgorithm::X25519] {
            let key = PKey::generate(algorithm).unwrap();
            let mut private = [0; 32];
            let mut public = [0; 32];
            let imported = PKey::private_key_from_raw_bytes(
                key.raw_private_key(&mut private).unwrap(),
                algorithm,
            )
            .unwrap();
            crate::util::cleanse(&mut private);
            assert!(imported.public_eq(&key));
            let imported = PKey::public_key_from_raw_bytes(
                key.raw_public_key(&mut public).unwrap(),
                algorithm,
            )
            .unwrap();
            assert!(imported.public_eq(&key));
            assert!(PKey::private_key_from_raw_bytes(&[], algorithm).is_err());
        }
    }

    #[test]
    fn restricted_rsa_pss_key_cannot_be_downgraded() {
        let der = include_bytes!("../test/rsa-pss-sha256-spki.der");
        assert!(PKey::public_key_from_der(der, &[KeyAlgorithm::Rsa]).is_err());
        assert!(PKey::public_key_from_der(der, &[KeyAlgorithm::RsaPssSha384]).is_err());
        let key = PKey::public_key_from_der(der, &[KeyAlgorithm::RsaPssSha256]).unwrap();
        assert_eq!(key.id(), Id::RSAPSS);
        assert!(key.rsa().is_err());
        let copy = key.copy_public_key().unwrap();
        assert_eq!(copy.id(), Id::RSAPSS);
        assert!(copy.rsa().is_err());
        assert!(copy.public_eq(&key));
        let encoded = copy.public_key_to_der().unwrap();
        assert!(PKey::public_key_from_der(&encoded, &[KeyAlgorithm::RsaPssSha384]).is_err());
        assert!(
            PKey::public_key_from_der(&encoded, &[KeyAlgorithm::RsaPssSha256])
                .unwrap()
                .public_eq(&key)
        );
    }

    #[test]
    fn post_quantum_seed_roundtrip() {
        for algorithm in [
            KeyAlgorithm::MlDsa44,
            KeyAlgorithm::MlKem768,
            KeyAlgorithm::XWing,
        ] {
            let key = PKey::generate(algorithm).unwrap();
            let len = key.private_seed_len().unwrap();
            let mut seed = crate::util::SecretBytes::zeroed(len).unwrap();
            let imported =
                PKey::private_key_from_seed(key.private_seed(&mut seed).unwrap(), algorithm)
                    .unwrap();
            assert!(imported.public_eq(&key));
            let public = key.copy_public_key().unwrap();
            assert!(public.public_eq(&key));
            // SAFETY: both native keys remain live during component inspection.
            unsafe {
                assert_eq!(ffi::EVP_PKEY_has_public(public.as_ptr()), 1);
                assert_eq!(ffi::EVP_PKEY_has_private(public.as_ptr()), 0);
            }
            assert!(PKey::private_key_from_seed(&[], algorithm).is_err());
            assert!(key.raw_private_key_len().is_err());
        }
    }
}
