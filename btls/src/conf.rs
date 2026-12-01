//! Trusted configuration data for legacy X.509 extension construction.

use std::ptr;

use foreign_types::ForeignType;
use openssl_macros::corresponds;

use crate::bio::MemBioSlice;
use crate::error::ErrorStack;
use crate::{cvt, cvt_p, ffi};

foreign_type_and_impl_send_sync! {
    type CType = ffi::CONF;
    fn drop = ffi::NCONF_free;

    /// An immutable, parsed native configuration database.
    pub struct Conf;
}

impl Conf {
    /// Parses trusted OpenSSL-style configuration bytes into a new database.
    ///
    /// The legacy configuration language permits variable expansion. Do not
    /// parse untrusted configuration or use it for untrusted extension values.
    ///
    /// # Errors
    ///
    /// The input contains a NUL byte, exceeds native BIO limits, is malformed,
    /// or native allocation fails.
    #[corresponds(NCONF_load_bio)]
    pub fn from_bytes(input: &[u8]) -> Result<Self, ErrorStack> {
        if input.contains(&0) {
            return Err(ErrorStack::internal_error_str(
                "configuration contains a NUL byte",
            ));
        }
        let bio = MemBioSlice::new(input)?;
        // SAFETY: BoringSSL accepts only a null method. The newly owned
        // configuration and borrowed input BIO remain live during parsing.
        unsafe {
            let conf = Self::from_ptr(cvt_p(ffi::NCONF_new(ptr::null_mut()))?);
            cvt(ffi::NCONF_load_bio(
                conf.as_ptr(),
                bio.as_ptr(),
                ptr::null_mut(),
            ))?;
            Ok(conf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Conf;

    #[test]
    fn rejects_invalid_or_nul_truncated_configurations() {
        assert!(Conf::from_bytes(b"[section\nkey=value\n").is_err());
        assert!(Conf::from_bytes(b"key=value\0ignored").is_err());
        assert!(Conf::from_bytes(b"[section]\nkey=value\n").is_ok());
    }
}
