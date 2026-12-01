//! Rivest–Shamir–Adleman cryptosystem
//!
//! RSA is one of the earliest asymmetric public key encryption schemes.
//! Like many other cryptosystems, RSA relies on the presumed difficulty of a hard
//! mathematical problem, namely factorization of the product of two large prime
//! numbers. At the moment there does not exist an algorithm that can factor such
//! large numbers in reasonable time. RSA is used in a wide variety of
//! applications including digital signatures and key exchanges such as
//! establishing a TLS/SSL connection.
//!
//! The RSA acronym is derived from the first letters of the surnames of the
//! algorithm's founding trio.
//!
//! # Example
//!
//! Generate a 2048-bit RSA key pair and use the public key to encrypt some data.
//!
//! ```rust
//! use btls::rsa::{Rsa, Padding};
//!
//! let rsa = Rsa::generate(2048).unwrap();
//! let data = b"foobar";
//! let mut buf = vec![0; rsa.size() as usize];
//! let encrypted_len = rsa.public_encrypt(data, &mut buf, Padding::PKCS1).unwrap();
//! ```
use foreign_types::{ForeignType, ForeignTypeRef};
use libc::c_int;
use openssl_macros::corresponds;
use std::fmt;
use std::mem;
use std::ptr;

use crate::bn::{BigNum, BigNumRef};
use crate::error::ErrorStack;
use crate::ffi;
use crate::pkey::{HasPrivate, HasPublic, Private, Public};
use crate::{cvt, cvt_n, cvt_p};

pub const EVP_PKEY_OP_SIGN: c_int = 1 << 3;
pub const EVP_PKEY_OP_VERIFY: c_int = 1 << 4;
pub const EVP_PKEY_OP_VERIFYRECOVER: c_int = 1 << 5;
pub const EVP_PKEY_OP_SIGNCTX: c_int = 1 << 6;
pub const EVP_PKEY_OP_VERIFYCTX: c_int = 1 << 7;
pub const EVP_PKEY_OP_ENCRYPT: c_int = 1 << 8;
pub const EVP_PKEY_OP_DECRYPT: c_int = 1 << 9;

pub const EVP_PKEY_OP_TYPE_SIG: c_int = EVP_PKEY_OP_SIGN
    | EVP_PKEY_OP_VERIFY
    | EVP_PKEY_OP_VERIFYRECOVER
    | EVP_PKEY_OP_SIGNCTX
    | EVP_PKEY_OP_VERIFYCTX;

pub const EVP_PKEY_OP_TYPE_CRYPT: c_int = EVP_PKEY_OP_ENCRYPT | EVP_PKEY_OP_DECRYPT;

/// Type of encryption padding to use.
///
/// Random length padding is primarily used to prevent attackers from
/// predicting or knowing the exact length of a plaintext message that
/// can possibly lead to breaking encryption.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Padding(c_int);

impl Padding {
    pub const NONE: Self = Self(ffi::RSA_NO_PADDING);
    pub const PKCS1: Self = Self(ffi::RSA_PKCS1_PADDING);
    pub const PKCS1_OAEP: Self = Self(ffi::RSA_PKCS1_OAEP_PADDING);
    pub const PKCS1_PSS: Self = Self(ffi::RSA_PKCS1_PSS_PADDING);

    /// Creates a `Padding` from an integer representation.
    #[must_use = "Use the wrapper returned for the supplied native representation."]
    pub const fn from_raw(value: c_int) -> Self {
        Self(value)
    }

    /// Returns the integer representation of `Padding`.
    #[must_use = "The returned native representation is needed by the caller."]
    pub const fn as_raw(self) -> c_int {
        self.0
    }
}

generic_foreign_type_and_impl_send_sync! {
    type CType = ffi::RSA;
    fn drop = ffi::RSA_free;

    /// An RSA key.
    pub struct Rsa<T>;

    /// Reference to `RSA`
    pub struct RsaRef<T>;
}

impl<T> Clone for Rsa<T> {
    fn clone(&self) -> Self {
        (**self).to_owned()
    }
}

impl<T> ToOwned for RsaRef<T> {
    type Owned = Rsa<T>;

    fn to_owned(&self) -> Rsa<T> {
        // SAFETY: this live native RSA key supports shared atomic reference
        // increments; the new Rust owner holds its own native reference.
        unsafe {
            ffi::RSA_up_ref(self.as_ptr());
            Rsa::from_ptr(self.as_ptr())
        }
    }
}

// Each capability-specific entry point delegates to the same bounds-checked
// transform. The caller selects only operations supported by its key type.
macro_rules! rsa_transform {
    ($(#[$meta:meta])* $name:ident, $native:path) => {
        $(#[$meta])*
        ///
        /// # Errors
        ///
        /// The input is invalid, the padding is unsupported, or the output is too small.
        pub fn $name(
            &self,
            from: &[u8],
            to: &mut [u8],
            padding: Padding,
        ) -> Result<usize, ErrorStack> {
            self.transform(from, to, padding, $native)
        }
    };
}

impl<T: HasPublic> RsaRef<T> {
    fn transform(
        &self,
        from: &[u8],
        to: &mut [u8],
        padding: Padding,
        operation: unsafe extern "C" fn(usize, *const u8, *mut u8, *mut ffi::RSA, c_int) -> c_int,
    ) -> Result<usize, ErrorStack> {
        if to.len() < usize::try_from(self.size()).map_err(ErrorStack::internal_error)? {
            return Err(ErrorStack::internal_error_str(
                "RSA output buffer too small",
            ));
        }
        // SAFETY: The live key has the components required by the public
        // wrapper's capability bound. The output buffer is at least RSA_size,
        // and the complete readable input slice is described by its length.
        let written = unsafe {
            cvt_n(operation(
                from.len(),
                from.as_ptr(),
                to.as_mut_ptr(),
                self.as_ptr(),
                padding.0,
            ))?
        };
        let written = usize::try_from(written).map_err(ErrorStack::internal_error)?;
        if written > to.len() {
            return Err(ErrorStack::internal_error_str(
                "invalid native RSA output size",
            ));
        }
        Ok(written)
    }
}

impl<T> RsaRef<T>
where
    T: HasPrivate,
{
    private_key_to_pem! {
        /// Serializes the private key to a PEM-encoded PKCS#1 RSAPrivateKey structure.
        ///
        /// The output will have a header of `-----BEGIN RSA PRIVATE KEY-----`.
        #[corresponds(PEM_write_bio_RSAPrivateKey)]
        private_key_to_pem,
        /// Serializes the private key to a PEM-encoded encrypted PKCS#1 RSAPrivateKey structure.
        ///
        /// The output will have a header of `-----BEGIN RSA PRIVATE KEY-----`.
        #[corresponds(PEM_write_bio_RSAPrivateKey)]
        private_key_to_pem_passphrase,
        ffi::PEM_write_bio_RSAPrivateKey
    }

    to_der! {
        secret,
        /// Serializes the private key to a DER-encoded PKCS#1 RSAPrivateKey structure.
        #[corresponds(i2d_RSAPrivateKey)]
        private_key_to_der,
        ffi::i2d_RSAPrivateKey
    }

    rsa_transform! {
        /// Decrypts data using the private key, returning the number of output bytes.
        private_decrypt, ffi::RSA_private_decrypt
    }

    rsa_transform! {
        /// Encrypts data using the private key, returning the number of output bytes.
        private_encrypt, ffi::RSA_private_encrypt
    }

    /// Returns a reference to the private exponent of the key.
    #[corresponds(RSA_get0_key)]
    #[must_use = "The returned key component is the result of this accessor."]
    pub fn d(&self) -> &BigNumRef {
        // SAFETY: The live private RSA key contains the private exponent; native returns a borrowed component tied to the key.
        unsafe {
            let mut d = ptr::null();
            RSA_get0_key(self.as_ptr(), ptr::null_mut(), ptr::null_mut(), &raw mut d);
            BigNumRef::from_ptr(d.cast_mut())
        }
    }

    /// Returns a reference to the first factor of the exponent of the key.
    #[corresponds(RSA_get0_factors)]
    #[must_use = "The returned key component is the result of this accessor."]
    pub fn p(&self) -> Option<&BigNumRef> {
        // SAFETY: Native returns an optional borrowed RSA prime factor tied to this key.
        unsafe {
            let mut p = ptr::null();
            RSA_get0_factors(self.as_ptr(), &raw mut p, ptr::null_mut());
            if p.is_null() {
                None
            } else {
                Some(BigNumRef::from_ptr(p.cast_mut()))
            }
        }
    }

    /// Returns a reference to the second factor of the exponent of the key.
    #[corresponds(RSA_get0_factors)]
    #[must_use = "The returned key component is the result of this accessor."]
    pub fn q(&self) -> Option<&BigNumRef> {
        // SAFETY: Native returns an optional borrowed RSA prime factor tied to this key.
        unsafe {
            let mut q = ptr::null();
            RSA_get0_factors(self.as_ptr(), ptr::null_mut(), &raw mut q);
            if q.is_null() {
                None
            } else {
                Some(BigNumRef::from_ptr(q.cast_mut()))
            }
        }
    }

    /// Returns a reference to the first exponent used for CRT calculations.
    #[corresponds(RSA_get0_crt_params)]
    #[must_use = "The returned key component is the result of this accessor."]
    pub fn dmp1(&self) -> Option<&BigNumRef> {
        // SAFETY: Native returns an optional borrowed RSA CRT exponent tied to this key.
        unsafe {
            let mut dp = ptr::null();
            RSA_get0_crt_params(self.as_ptr(), &raw mut dp, ptr::null_mut(), ptr::null_mut());
            if dp.is_null() {
                None
            } else {
                Some(BigNumRef::from_ptr(dp.cast_mut()))
            }
        }
    }

    /// Returns a reference to the second exponent used for CRT calculations.
    #[corresponds(RSA_get0_crt_params)]
    #[must_use = "The returned key component is the result of this accessor."]
    pub fn dmq1(&self) -> Option<&BigNumRef> {
        // SAFETY: Native returns an optional borrowed RSA CRT exponent tied to this key.
        unsafe {
            let mut dq = ptr::null();
            RSA_get0_crt_params(self.as_ptr(), ptr::null_mut(), &raw mut dq, ptr::null_mut());
            if dq.is_null() {
                None
            } else {
                Some(BigNumRef::from_ptr(dq.cast_mut()))
            }
        }
    }

    /// Returns a reference to the coefficient used for CRT calculations.
    #[corresponds(RSA_get0_crt_params)]
    #[must_use = "The returned key component is the result of this accessor."]
    pub fn iqmp(&self) -> Option<&BigNumRef> {
        // SAFETY: Native returns an optional borrowed RSA CRT coefficient tied to this key.
        unsafe {
            let mut qi = ptr::null();
            RSA_get0_crt_params(self.as_ptr(), ptr::null_mut(), ptr::null_mut(), &raw mut qi);
            if qi.is_null() {
                None
            } else {
                Some(BigNumRef::from_ptr(qi.cast_mut()))
            }
        }
    }
}

impl<T> RsaRef<T>
where
    T: HasPublic,
{
    to_pem! {
        /// Serializes the public key into a PEM-encoded SubjectPublicKeyInfo structure.
        ///
        /// The output will have a header of `-----BEGIN PUBLIC KEY-----`.
        #[corresponds(PEM_write_bio_RSA_PUBKEY)]
        public_key_to_pem,
        ffi::PEM_write_bio_RSA_PUBKEY
    }

    to_der! {
        /// Serializes the public key into a DER-encoded SubjectPublicKeyInfo structure.
        #[corresponds(i2d_RSA_PUBKEY)]
        public_key_to_der,
        ffi::i2d_RSA_PUBKEY
    }

    to_pem! {
        /// Serializes the public key into a PEM-encoded PKCS#1 RSAPublicKey structure.
        ///
        /// The output will have a header of `-----BEGIN RSA PUBLIC KEY-----`.
        #[corresponds(PEM_write_bio_RSAPublicKey)]
        public_key_to_pem_pkcs1,
        ffi::PEM_write_bio_RSAPublicKey
    }

    to_der! {
        /// Serializes the public key into a DER-encoded PKCS#1 RSAPublicKey structure.
        #[corresponds(i2d_RSAPublicKey)]
        public_key_to_der_pkcs1,
        ffi::i2d_RSAPublicKey
    }

    /// Returns the size of the modulus in bytes.
    #[corresponds(RSA_size)]
    #[must_use = "Use the returned cryptographic size or bit count to validate parameters."]
    pub fn size(&self) -> u32 {
        // SAFETY: the native RSA key remains live for this read-only size query.
        unsafe { ffi::RSA_size(self.as_ptr()) }
    }

    rsa_transform! {
        /// Decrypts data using the public key, returning the number of output bytes.
        public_decrypt, ffi::RSA_public_decrypt
    }

    rsa_transform! {
        /// Encrypts data using the public key, returning the number of output bytes.
        public_encrypt, ffi::RSA_public_encrypt
    }

    /// Checks the basic validity of the RSA components.
    ///
    /// For public keys this checks the modulus and exponent. For private keys
    /// with factors it also checks their consistency with the other components.
    /// This does not prove that the key was generated securely.
    ///
    /// # Errors
    ///
    /// The native validity checks fail or cannot be completed.
    #[corresponds(RSA_check_key)]
    pub fn check_key(&self) -> Result<(), ErrorStack> {
        // SAFETY: the live key remains borrowed during native validation.
        unsafe { cvt(ffi::RSA_check_key(self.as_ptr())) }
    }

    /// Returns a reference to the modulus of the key.
    #[corresponds(RSA_get0_key)]
    #[must_use = "The returned key component is the result of this accessor."]
    pub fn n(&self) -> &BigNumRef {
        // SAFETY: The live public RSA key contains its modulus; native returns a borrowed component.
        unsafe {
            let mut n = ptr::null();
            RSA_get0_key(self.as_ptr(), &raw mut n, ptr::null_mut(), ptr::null_mut());
            BigNumRef::from_ptr(n.cast_mut())
        }
    }

    /// Returns a reference to the public exponent of the key.
    #[corresponds(RSA_get0_key)]
    #[must_use = "The returned key component is the result of this accessor."]
    pub fn e(&self) -> &BigNumRef {
        // SAFETY: The live public RSA key contains its exponent; native returns a borrowed component.
        unsafe {
            let mut e = ptr::null();
            RSA_get0_key(self.as_ptr(), ptr::null_mut(), &raw mut e, ptr::null_mut());
            BigNumRef::from_ptr(e.cast_mut())
        }
    }
}

impl Rsa<Public> {
    /// Creates a new RSA key with only public components.
    ///
    /// `n` is the modulus common to both public and private key.
    /// `e` is the public exponent.
    ///
    /// # Errors
    ///
    /// The components fail native validity checks or allocation fails.
    #[corresponds(RSA_new)]
    pub fn from_public_components(n: BigNum, e: BigNum) -> Result<Self, ErrorStack> {
        // SAFETY: the RSA allocation is owned immediately, so any native
        // setter failure drops it. The setter transfers the BigNums only on success.
        unsafe {
            let rsa = Self::from_ptr(cvt_p(ffi::RSA_new())?);
            cvt(RSA_set0_key(
                rsa.as_ptr(),
                n.as_ptr(),
                e.as_ptr(),
                ptr::null_mut(),
            ))?;
            mem::forget((n, e));
            rsa.check_key()?;
            Ok(rsa)
        }
    }

    from_pem! {
        /// Decodes a PEM-encoded SubjectPublicKeyInfo structure containing an RSA key.
        ///
        /// The input should have a header of `-----BEGIN PUBLIC KEY-----`.
        #[corresponds(PEM_read_bio_RSA_PUBKEY)]
        public_key_from_pem,
        Rsa<Public>,
        ffi::PEM_read_bio_RSA_PUBKEY
    }

    from_pem! {
        /// Decodes a PEM-encoded PKCS#1 RSAPublicKey structure.
        ///
        /// The input should have a header of `-----BEGIN RSA PUBLIC KEY-----`.
        #[corresponds(PEM_read_bio_RSAPublicKey)]
        public_key_from_pem_pkcs1,
        Rsa<Public>,
        ffi::PEM_read_bio_RSAPublicKey
    }

    from_der! {
        /// Decodes a DER-encoded SubjectPublicKeyInfo structure containing an RSA key.
        #[corresponds(d2i_RSA_PUBKEY)]
        public_key_from_der,
        Rsa<Public>,
        ffi::d2i_RSA_PUBKEY,
        ::libc::c_long
    }

    from_der! {
        /// Decodes a DER-encoded PKCS#1 RSAPublicKey structure.
        #[corresponds(d2i_RSAPublicKey)]
        public_key_from_der_pkcs1,
        Rsa<Public>,
        ffi::d2i_RSAPublicKey,
        ::libc::c_long
    }
}

pub struct RsaPrivateKeyBuilder {
    rsa: Rsa<Private>,
}

impl RsaPrivateKeyBuilder {
    /// Creates a new `RsaPrivateKeyBuilder`.
    ///
    /// `n` is the modulus common to both public and private key.
    /// `e` is the public exponent and `d` is the private exponent.
    #[corresponds(RSA_new)]
    pub fn new(n: BigNum, e: BigNum, d: BigNum) -> Result<Self, ErrorStack> {
        // SAFETY: own the new RSA allocation before calling its setter.
        // Native consumes all provided BigNums only after a successful return.
        unsafe {
            let rsa = Rsa::from_ptr(cvt_p(ffi::RSA_new())?);
            cvt(RSA_set0_key(
                rsa.as_ptr(),
                n.as_ptr(),
                e.as_ptr(),
                d.as_ptr(),
            ))?;
            mem::forget((n, e, d));
            Ok(Self { rsa })
        }
    }

    /// Sets the factors of the Rsa key.
    ///
    /// `p` and `q` are the first and second factors of `n`.
    #[corresponds(RSA_set0_factors)]
    pub fn set_factors(self, p: BigNum, q: BigNum) -> Result<Self, ErrorStack> {
        // SAFETY: this builder owns its RSA object exclusively; native accepts
        // the two factors only on success, when Rust relinquishes ownership.
        unsafe {
            cvt(RSA_set0_factors(self.rsa.as_ptr(), p.as_ptr(), q.as_ptr()))?;
            mem::forget((p, q));
        }
        Ok(self)
    }

    /// Sets the Chinese Remainder Theorem params of the Rsa key.
    ///
    /// `dmp1`, `dmq1`, and `iqmp` are the exponents and coefficient for
    /// CRT calculations which is used to speed up RSA operations.
    #[corresponds(RSA_set0_crt_params)]
    pub fn set_crt_params(
        self,
        exponent_p: BigNum,
        exponent_q: BigNum,
        inverse_q: BigNum,
    ) -> Result<Self, ErrorStack> {
        // SAFETY: the exclusive builder gives native ownership of its three
        // CRT values only after the native setter reports success.
        unsafe {
            cvt(RSA_set0_crt_params(
                self.rsa.as_ptr(),
                exponent_p.as_ptr(),
                exponent_q.as_ptr(),
                inverse_q.as_ptr(),
            ))?;
            mem::forget((exponent_p, exponent_q, inverse_q));
        }
        Ok(self)
    }

    /// Returns the RSA key after native validity checks.
    ///
    /// # Errors
    ///
    /// The components fail native validity checks or validation cannot complete.
    pub fn build(self) -> Result<Rsa<Private>, ErrorStack> {
        self.rsa.check_key()?;
        Ok(self.rsa)
    }
}

impl Rsa<Private> {
    /// Generates a public/private key pair with the specified size.
    ///
    /// The public exponent will be 65537.
    #[corresponds(RSA_generate_key_ex)]
    pub fn generate(bits: u32) -> Result<Self, ErrorStack> {
        let e = BigNum::from_u32(ffi::RSA_F4 as u32)?;
        Self::generate_with_e(bits, &e)
    }

    /// Generates a public/private key pair with the specified size and a custom exponent.
    ///
    /// Unless you have specific needs and know what you're doing, use `Rsa::generate` instead.
    #[corresponds(RSA_generate_key_ex)]
    pub fn generate_with_e(bits: u32, e: &BigNumRef) -> Result<Self, ErrorStack> {
        let bits = c_int::try_from(bits).map_err(ErrorStack::internal_error)?;
        // SAFETY: own the native key before starting generation. The readable
        // public exponent remains borrowed for the complete native invocation.
        unsafe {
            let rsa = Self::from_ptr(cvt_p(ffi::RSA_new())?);
            cvt(ffi::RSA_generate_key_ex(
                rsa.0,
                bits,
                e.as_ptr(),
                ptr::null_mut(),
            ))?;
            Ok(rsa)
        }
    }

    // FIXME these need to identify input formats
    private_key_from_pem! {
        /// Deserializes a private key from a PEM-encoded PKCS#1 RSAPrivateKey structure.
        #[corresponds(PEM_read_bio_RSAPrivateKey)]
        private_key_from_pem,

        /// Deserializes a private key from a PEM-encoded encrypted PKCS#1 RSAPrivateKey structure.
        #[corresponds(PEM_read_bio_RSAPrivateKey)]
        private_key_from_pem_passphrase,

        /// Deserializes a private key from a PEM-encoded encrypted PKCS#1 RSAPrivateKey structure.
        ///
        /// The callback should fill the password into the provided buffer and return its length.
        #[corresponds(PEM_read_bio_RSAPrivateKey)]
        private_key_from_pem_callback,
        Rsa<Private>,
        ffi::PEM_read_bio_RSAPrivateKey
    }

    from_der! {
        /// Decodes a DER-encoded PKCS#1 RSAPrivateKey structure.
        #[corresponds(d2i_RSAPrivateKey)]
        private_key_from_der,
        Rsa<Private>,
        ffi::d2i_RSAPrivateKey,
        ::libc::c_long
    }
}

impl<T> fmt::Debug for Rsa<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Rsa")
    }
}

use crate::ffi::{
    RSA_get0_crt_params, RSA_get0_factors, RSA_get0_key, RSA_set0_crt_params, RSA_set0_factors,
    RSA_set0_key,
};

#[cfg(test)]
mod test {
    use crate::symm::Cipher;

    use super::*;

    #[test]
    fn test_from_password() {
        let key = include_bytes!("../test/rsa-encrypted.pem");
        Rsa::private_key_from_pem_passphrase(key, b"mypass").unwrap();
    }

    #[test]
    fn legacy_pem_accepts_binary_and_empty_passwords() {
        let key = Rsa::generate(2048).unwrap();
        for password in [&b"before\0after"[..], &b""[..]] {
            let pem = key
                .private_key_to_pem_passphrase(Cipher::aes_128_cbc(), password)
                .unwrap();
            let decoded = Rsa::private_key_from_pem_passphrase(&pem, password).unwrap();
            assert_eq!(decoded.n(), key.n());
            let error = Rsa::private_key_from_pem_callback(&pem, |_| {
                Err(ErrorStack::internal_error_str("refused password"))
            })
            .unwrap_err();
            assert_eq!(error.to_string(), "[refused password]");
        }
    }

    #[test]
    fn test_from_password_callback() {
        let mut password_queried = false;
        let key = include_bytes!("../test/rsa-encrypted.pem");
        Rsa::private_key_from_pem_callback(key, |password| {
            password_queried = true;
            password[..6].copy_from_slice(b"mypass");
            Ok(6)
        })
        .unwrap();

        assert!(password_queried);
    }

    #[test]
    fn rejects_modulus_bits_outside_native_integer_range() {
        assert!(Rsa::generate(u32::MAX).is_err());
    }

    #[test]
    fn test_to_password() {
        let key = Rsa::generate(2048).unwrap();
        let pem = key
            .private_key_to_pem_passphrase(Cipher::aes_128_cbc(), b"foobar")
            .unwrap();
        Rsa::private_key_from_pem_passphrase(&pem, b"foobar").unwrap();
        assert!(Rsa::private_key_from_pem_passphrase(&pem, b"fizzbuzz").is_err());
    }

    #[test]
    fn rejects_small_output_and_trailing_der() {
        let key = Rsa::private_key_from_pem(include_bytes!("../test/rsa.pem")).unwrap();
        assert!(
            key.public_encrypt(b"message", &mut [0; 1], Padding::PKCS1)
                .is_err()
        );
        let der = key.private_key_to_der().unwrap();
        assert!(Rsa::private_key_from_der(&der).is_ok());
        let mut trailing = crate::SecretBytes::zeroed(der.len() + 1).unwrap();
        trailing[..der.len()].copy_from_slice(&der);
        assert!(Rsa::private_key_from_der(&trailing).is_err());
    }

    #[test]
    fn test_public_encrypt_private_decrypt_with_padding() {
        let key = include_bytes!("../test/rsa.pem.pub");
        let public_key = Rsa::public_key_from_pem(key).unwrap();

        let mut result = vec![0; public_key.size() as usize];
        let original_data = b"This is test";
        let len = public_key
            .public_encrypt(original_data, &mut result, Padding::PKCS1)
            .unwrap();
        assert_eq!(len, 256);

        let pkey = include_bytes!("../test/rsa.pem");
        let private_key = Rsa::private_key_from_pem(pkey).unwrap();
        let mut dec_result = vec![0; private_key.size() as usize];
        let len = private_key
            .private_decrypt(&result, &mut dec_result, Padding::PKCS1)
            .unwrap();

        assert_eq!(&dec_result[..len], original_data);
    }

    #[test]
    fn test_private_encrypt() {
        let k0 = Rsa::generate(512).unwrap();
        let k0pkey = k0.public_key_to_pem().unwrap();
        let k1 = Rsa::public_key_from_pem(&k0pkey).unwrap();

        let msg = vec![0xdeu8, 0xadu8, 0xd0u8, 0x0du8];

        let mut emesg = vec![0; k0.size() as usize];
        k0.private_encrypt(&msg, &mut emesg, Padding::PKCS1)
            .unwrap();
        let mut dmesg = vec![0; k1.size() as usize];
        let len = k1
            .public_decrypt(&emesg, &mut dmesg, Padding::PKCS1)
            .unwrap();
        assert_eq!(msg, &dmesg[..len]);
    }

    #[test]
    fn test_public_encrypt() {
        let k0 = Rsa::generate(512).unwrap();
        let k0pkey = k0.private_key_to_pem().unwrap();
        let k1 = Rsa::private_key_from_pem(&k0pkey).unwrap();

        let msg = vec![0xdeu8, 0xadu8, 0xd0u8, 0x0du8];

        let mut emesg = vec![0; k0.size() as usize];
        k0.public_encrypt(&msg, &mut emesg, Padding::PKCS1).unwrap();
        let mut dmesg = vec![0; k1.size() as usize];
        let len = k1
            .private_decrypt(&emesg, &mut dmesg, Padding::PKCS1)
            .unwrap();
        assert_eq!(msg, &dmesg[..len]);
    }

    #[test]
    fn test_public_key_from_pem_pkcs1() {
        let key = include_bytes!("../test/pkcs1.pem.pub");
        Rsa::public_key_from_pem_pkcs1(key).unwrap();
    }

    #[test]
    fn rejects_spki_when_pkcs1_public_key_expected() {
        let key = include_bytes!("../test/key.pem.pub");
        assert!(Rsa::public_key_from_pem_pkcs1(key).is_err());
    }

    #[test]
    fn test_public_key_to_pem_pkcs1() {
        let keypair = Rsa::generate(512).unwrap();
        let pubkey_pem = keypair.public_key_to_pem_pkcs1().unwrap();
        Rsa::public_key_from_pem_pkcs1(&pubkey_pem).unwrap();
    }

    #[test]
    fn rejects_generated_spki_when_pkcs1_public_key_expected() {
        let keypair = Rsa::generate(512).unwrap();
        let pubkey_pem = keypair.public_key_to_pem().unwrap();
        assert!(Rsa::public_key_from_pem_pkcs1(&pubkey_pem).is_err());
    }

    #[test]
    fn test_pem_pkcs1_encrypt() {
        let keypair = Rsa::generate(2048).unwrap();
        let pubkey_pem = keypair.public_key_to_pem_pkcs1().unwrap();
        let pubkey = Rsa::public_key_from_pem_pkcs1(&pubkey_pem).unwrap();
        let msg = b"Hello, world!";

        let mut encrypted = vec![0; pubkey.size() as usize];
        let len = pubkey
            .public_encrypt(msg, &mut encrypted, Padding::PKCS1)
            .unwrap();
        assert!(len > msg.len());
        let mut decrypted = vec![0; keypair.size() as usize];
        let len = keypair
            .private_decrypt(&encrypted, &mut decrypted, Padding::PKCS1)
            .unwrap();
        assert_eq!(len, msg.len());
        assert_eq!(&decrypted[..len], msg);
    }

    #[test]
    fn test_pem_pkcs1_padding() {
        let keypair = Rsa::generate(2048).unwrap();
        let pubkey_pem = keypair.public_key_to_pem_pkcs1().unwrap();
        let pubkey = Rsa::public_key_from_pem_pkcs1(&pubkey_pem).unwrap();
        let msg = b"foo";

        let mut encrypted1 = vec![0; pubkey.size() as usize];
        let mut encrypted2 = vec![0; pubkey.size() as usize];
        let len1 = pubkey
            .public_encrypt(msg, &mut encrypted1, Padding::PKCS1)
            .unwrap();
        let len2 = pubkey
            .public_encrypt(msg, &mut encrypted2, Padding::PKCS1)
            .unwrap();
        assert!(len1 > (msg.len() + 1));
        assert_eq!(len1, len2);
        assert_ne!(encrypted1, encrypted2);
    }

    #[test]
    fn clone() {
        let key = Rsa::generate(2048).unwrap();
        let shared = key.clone();
        assert_eq!(key.n().to_vec(), shared.n().to_vec());
        drop(key);
        shared.check_key().unwrap();
    }

    #[test]
    fn component_constructors_reject_invalid_rsa_keys_and_consume_errors() {
        let key = Rsa::generate(2048).unwrap();
        let modulus = key.n().to_owned().unwrap();
        let exponent = key.e().to_owned().unwrap();
        let public = Rsa::from_public_components(modulus, exponent).unwrap();
        public.check_key().unwrap();

        for e in [0, 1, 2, 4] {
            let error = Rsa::from_public_components(
                key.n().to_owned().unwrap(),
                BigNum::from_u32(e).unwrap(),
            )
            .unwrap_err();
            assert!(!error.errors().is_empty());
            assert!(ErrorStack::get().errors().is_empty());
        }

        let mut even_modulus = key.n().to_vec();
        *even_modulus.last_mut().unwrap() &= !1;
        assert!(
            Rsa::from_public_components(
                BigNum::from_slice(&even_modulus).unwrap(),
                key.e().to_owned().unwrap(),
            )
            .is_err()
        );
        assert!(ErrorStack::get().errors().is_empty());

        let builder = RsaPrivateKeyBuilder::new(
            key.n().to_owned().unwrap(),
            key.e().to_owned().unwrap(),
            key.n().to_owned().unwrap(),
        )
        .unwrap();
        assert!(builder.build().is_err());
        assert!(ErrorStack::get().errors().is_empty());

        let rebuilt = RsaPrivateKeyBuilder::new(
            key.n().to_owned().unwrap(),
            key.e().to_owned().unwrap(),
            key.d().to_owned().unwrap(),
        )
        .unwrap()
        .set_factors(
            key.p().unwrap().to_owned().unwrap(),
            key.q().unwrap().to_owned().unwrap(),
        )
        .unwrap()
        .build()
        .unwrap();
        rebuilt.check_key().unwrap();
    }

    #[test]
    fn generate_with_e() {
        let e = BigNum::from_u32(0x10001).unwrap();
        Rsa::generate_with_e(2048, &e).unwrap();
    }
}
