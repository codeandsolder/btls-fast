use crate::error::ErrorStack;
use crate::ffi;
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl_macros::corresponds;
use std::{mem, ptr};

use crate::bn::{BigNum, BigNumRef};
use crate::pkey::{HasParams, Params};
use crate::util::{ForeignTypeRefExt, NativeBuffer};
use crate::{cvt, cvt_nz, cvt_p};

generic_foreign_type_and_impl_send_sync! {
    type CType = ffi::DH;
    fn drop = ffi::DH_free;

    /// Native Diffie-Hellman parameters.
    pub struct Dh<T>;

    /// A borrowed Diffie-Hellman parameter set.
    pub struct DhRef<T>;
}

impl<T> DhRef<T>
where
    T: HasParams,
{
    /// Borrows the group modulus.
    #[must_use = "Use the modulus to inspect the group parameters."]
    pub fn p(&self) -> &BigNumRef {
        // SAFETY: HasParams guarantees a live modulus owned by the DH object.
        unsafe { BigNumRef::from_ptr(ffi::DH_get0_p(self.as_ptr()).cast_mut()) }
    }

    /// Borrows the group generator.
    #[must_use = "Use the generator to inspect the group parameters."]
    pub fn g(&self) -> &BigNumRef {
        // SAFETY: HasParams guarantees a live generator owned by the DH object.
        unsafe { BigNumRef::from_ptr(ffi::DH_get0_g(self.as_ptr()).cast_mut()) }
    }

    /// Borrows the explicit subgroup order, if one is configured.
    #[must_use = "Check whether the group has an explicit subgroup order."]
    pub fn q(&self) -> Option<&BigNumRef> {
        // SAFETY: the optional native component is borrowed from self.
        unsafe { BigNumRef::from_const_ptr_opt(ffi::DH_get0_q(self.as_ptr())) }
    }

    /// Validates the mathematical group parameters.
    ///
    /// For an explicit subgroup, the modulus and subgroup order must be prime,
    /// the subgroup order must divide the modulus minus one, and the generator
    /// must have that order. Without a subgroup order, require a safe prime and
    /// a nontrivial generator (of order q or 2q, where q = (p - 1) / 2).
    /// This does not enforce an application-specific minimum security strength.
    /// Primality tests can be expensive.
    ///
    /// # Errors
    /// Invalid parameters, unsupported modulus size, or native computation failure.
    #[corresponds(DH_check)]
    pub fn check_parameters(&self) -> Result<(), ErrorStack> {
        let p = self.p();
        let g = self.g();
        let q = self.q();
        let one = BigNum::from_u32(1)?;
        if p <= &*one
            || p.is_even()
            || p.num_bits() > ffi::OPENSSL_DH_MAX_MODULUS_BITS.cast_unsigned()
            || g <= &*one
            || q.is_some_and(|q| q <= &*one || q >= p)
        {
            return Err(ErrorStack::internal_error_str(
                "invalid DH group parameters",
            ));
        }
        let mut upper = p.to_owned()?;
        upper.sub_word(1)?;
        if g >= &*upper {
            return Err(ErrorStack::internal_error_str("invalid DH generator"));
        }
        let mut flags = 0;
        // SAFETY: self retains the checked, immutable native group and flags
        // is a writable native integer. Native validates primality and subgroup.
        unsafe { cvt(ffi::DH_check(self.as_ptr(), &raw mut flags))? };
        if q.is_none() {
            // Native's legacy q-less generator checks only recognize specific
            // small generators and congruences. For a safe prime, the range
            // check above excludes the only elements of order one or two.
            flags &=
                !(ffi::DH_CHECK_NOT_SUITABLE_GENERATOR | ffi::DH_CHECK_UNABLE_TO_CHECK_GENERATOR);
        }
        if flags != 0 {
            return Err(ErrorStack::internal_error_str(
                "invalid DH group parameters",
            ));
        }
        Ok(())
    }

    fn require_pkcs3_parameters(&self) -> Result<(), ErrorStack> {
        if self.q().is_some() {
            return Err(ErrorStack::internal_error_str(
                "PKCS #3 cannot encode an explicit DH subgroup order",
            ));
        }
        Ok(())
    }

    /// Serializes parameters without an explicit subgroup order to a PEM-encoded PKCS #3 DHparameter.
    ///
    /// # Errors
    /// An explicit subgroup order would be lost, or native encoding fails.
    #[corresponds(PEM_write_bio_DHparams)]
    pub fn params_to_pem(&self) -> Result<Vec<u8>, ErrorStack> {
        self.require_pkcs3_parameters()?;
        let bio = crate::bio::MemBio::new()?;
        // SAFETY: self and the owned output BIO remain live during encoding.
        unsafe { cvt(ffi::PEM_write_bio_DHparams(bio.as_ptr(), self.as_ptr()))? };
        Ok(bio.get_buf()?.to_owned())
    }

    /// Serializes parameters without an explicit subgroup order to a DER-encoded PKCS #3 DHparameter.
    ///
    /// # Errors
    /// An explicit subgroup order would be lost, or native encoding fails.
    #[corresponds(i2d_DHparams)]
    pub fn params_to_der(&self) -> Result<Vec<u8>, ErrorStack> {
        self.require_pkcs3_parameters()?;
        let mut output = NativeBuffer::new();
        // SAFETY: self remains live; a null output slot requests an owned
        // native allocation with its initialized byte count.
        unsafe {
            let len = cvt_nz(ffi::i2d_DHparams(self.as_ptr(), output.output()))?;
            output.copy(len.get())
        }
    }
}

impl Dh<Params> {
    /// Constructs parameters from a prime modulus, generator, and optional subgroup order.
    ///
    /// Validates mathematical group parameters before returning them. This is
    /// potentially expensive and does not enforce a minimum security strength.
    ///
    /// # Errors
    ///
    /// Returns an error if parameters are invalid or native allocation or validation fails.
    #[corresponds(DH_set0_pqg)]
    pub fn from_params(p: BigNum, g: BigNum, q: Option<BigNum>) -> Result<Self, ErrorStack> {
        // SAFETY: allocation is owned before installation, both required
        // components are non-null, and the optional q may be null.
        // Native transfers ownership only after successful installation.
        unsafe {
            let dh = Self::from_ptr(cvt_p(ffi::DH_new())?);
            let q_ptr = q.as_ref().map_or(ptr::null_mut(), ForeignType::as_ptr);
            cvt(ffi::DH_set0_pqg(dh.as_ptr(), p.as_ptr(), q_ptr, g.as_ptr()))?;
            mem::forget((p, g, q));
            dh.check_parameters()?;
            Ok(dh)
        }
    }

    from_pem! {
        /// Deserializes a PEM-encoded PKCS #3 DHparameters structure.
        ///
        /// The input should have a header of `-----BEGIN DH PARAMETERS-----`.
        /// Call [`DhRef::check_parameters`] before using externally supplied groups.
        #[corresponds(PEM_read_bio_DHparams)]
        params_from_pem,
        Dh<Params>,
        ffi::PEM_read_bio_DHparams
    }

    from_der! {
        /// Deserializes a DER-encoded PKCS #3 DHparameters structure.
        ///
        /// Call [`DhRef::check_parameters`] before using externally supplied groups.
        #[corresponds(d2i_DHparams)]
        params_from_der,
        Dh<Params>,
        ffi::d2i_DHparams,
        ::libc::c_long
    }
}

#[cfg(test)]
mod tests {
    use crate::bn::BigNum;
    use crate::dh::Dh;

    #[test]
    fn test_dh() {
        let p = BigNum::from_hex_str(
            "87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF\
             4561B2AA3016C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B47\
             58C022E0B1EF4275BF7B6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76B6\
             3ACAE1CAA6B7902D52526735488A0EF13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5\
             140564251CCACB83E6B486F6B3CA3F7971506026C0B857F689962856DED4010ABD0BE621C3A3960A54E710\
             C375F26375D7014103A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE91E1A1597",
        )
        .unwrap();
        let g = BigNum::from_hex_str(
            "3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA12510DBC15077BE463FFF4FED\
             4AAC0BB555BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931C77A\
             57F2DDF463E5E9EC144B777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193B5\
             045AF2767164E1DFC967C1FB3F2E55A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14C8484B1E\
             052588B9B7D2BBD2DF016199ECD06E1557CD0915B3353BBB64E0EC377FD028370DF92B52C7891428CDC67E\
             B6184B523D1DB246C32F63078490F00EF8D647D148D47954515E2327CFEF98C582664B4C0F6CC41659",
        )
        .unwrap();
        let q = BigNum::from_hex_str(
            "8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3",
        )
        .unwrap();
        let dh = Dh::from_params(p, g, Some(q)).unwrap();
        assert!(dh.q().is_some());
        assert!(dh.params_to_der().is_err());
        assert!(dh.params_to_pem().is_err());
    }

    #[test]
    fn validates_arbitrary_small_safe_prime_generators_and_subgroups() {
        let n = |value| BigNum::from_u32(value).unwrap();
        // Small values are only mathematical test fixtures, not secure groups.
        for generator in [2, 3, 5, 7] {
            let dh = Dh::from_params(n(23), n(generator), None).unwrap();
            assert!(dh.q().is_none());
            let roundtrip = Dh::params_from_der(&dh.params_to_der().unwrap()).unwrap();
            roundtrip.check_parameters().unwrap();
            assert_eq!(roundtrip.p(), dh.p());
            assert_eq!(roundtrip.g(), dh.g());
        }
        let dh = Dh::from_params(n(23), n(2), Some(n(11))).unwrap();
        assert_eq!(dh.q(), Some(&*n(11)));
        assert!(dh.params_to_der().is_err());
        assert!(dh.params_to_pem().is_err());

        for (p, g, q) in [
            (21, 2, None),
            (29, 2, None),
            (23, 1, None),
            (23, 22, None),
            (23, 5, Some(11)),
            (23, 2, Some(7)),
            (23, 2, Some(0)),
            (23, 2, Some(22)),
        ] {
            assert!(Dh::from_params(n(p), n(g), q.map(n)).is_err());
        }
    }

    #[test]
    fn test_dh_from_pem() {
        let params = include_bytes!("../test/dhparams.pem");
        let dh = Dh::params_from_pem(params).unwrap();
        assert_ne!(dh.params_to_der().unwrap(), [] as [u8; 0]);
    }

    #[test]
    fn test_dh_from_der() {
        let params = include_bytes!("../test/dhparams.pem");
        let dh = Dh::params_from_pem(params).unwrap();
        let der = dh.params_to_der().unwrap();
        Dh::params_from_der(&der).unwrap();
    }
}
