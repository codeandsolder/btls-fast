//! Add extensions to an `X509` certificate or certificate request.
//!
//! The extensions defined for X.509 v3 certificates provide methods for
//! associating additional attributes with users or public keys and for
//! managing relationships between CAs. The extensions created using this
//! module can be used with `X509v3Context` objects.
//!
//! # Example
//!
//! ```rust
//! use btls::x509::extension::BasicConstraints;
//! use btls::x509::X509Extension;
//!
//! let mut bc = BasicConstraints::new();
//! let bc = bc.critical().ca().pathlen(1);
//! let extension: X509Extension = bc.build().unwrap();
//! ```
use std::{net::IpAddr, ptr};

use crate::asn1::{Asn1BitString, Asn1Integer, Asn1Object};
use crate::error::ErrorStack;
use crate::nid::Nid;
use crate::x509::{GeneralName, Stack, X509Extension, X509v3Context};
use crate::{cvt, cvt_p, ffi};
use foreign_types::ForeignType;

/// An extension which indicates whether a certificate is a CA certificate.
pub struct BasicConstraints {
    critical: bool,
    ca: bool,
    pathlen: Option<u32>,
}

impl Default for BasicConstraints {
    fn default() -> Self {
        Self::new()
    }
}

impl BasicConstraints {
    /// Construct a new `BasicConstraints` extension.
    #[must_use = "Configure or consume the returned builder or cryptographic state."]
    pub const fn new() -> Self {
        Self {
            critical: false,
            ca: false,
            pathlen: None,
        }
    }

    /// Sets the `critical` flag to `true`. The extension will be critical.
    pub const fn critical(&mut self) -> &mut Self {
        self.critical = true;
        self
    }

    /// Sets the `ca` flag to `true`.
    pub const fn ca(&mut self) -> &mut Self {
        self.ca = true;
        self
    }

    /// Limits the number of non-self-issued intermediate CAs that may follow
    /// this CA in a certification path. Requires `ca()` before building.
    pub const fn pathlen(&mut self, pathlen: u32) -> &mut Self {
        self.pathlen = Some(pathlen);
        self
    }

    /// Return the `BasicConstraints` extension as an `X509Extension`.
    ///
    /// # Errors
    ///
    /// A path length is specified for a non-CA certificate, or native
    /// extension creation fails.
    pub fn build(&self) -> Result<X509Extension, ErrorStack> {
        if self.pathlen.is_some() && !self.ca {
            return Err(ErrorStack::internal_error_str(
                "path length requires a CA certificate",
            ));
        }
        let pathlen = self
            .pathlen
            .map(|value| Asn1Integer::from_u64(u64::from(value)))
            .transpose()?;
        let mut native = ffi::BASIC_CONSTRAINTS {
            ca: i32::from(self.ca),
            pathlen: pathlen
                .as_ref()
                .map_or(ptr::null_mut(), ForeignType::as_ptr),
        };
        // SAFETY: the initialized native structure and optional owned integer
        // remain live during synchronous ASN.1 encoding.
        unsafe {
            X509Extension::new_internal(
                Nid::BASIC_CONSTRAINTS,
                self.critical,
                (&raw mut native).cast(),
            )
        }
    }
}

/// Flags that select individual X.509 `KeyUsage` bits without storing a separate
/// boolean for each possible usage.
#[repr(u16)]
#[derive(Clone, Copy)]
enum KeyUsageFlag {
    Critical = 1 << 0,
    DigitalSignature = 1 << 1,
    NonRepudiation = 1 << 2,
    KeyEncipherment = 1 << 3,
    DataEncipherment = 1 << 4,
    KeyAgreement = 1 << 5,
    KeyCertSign = 1 << 6,
    CrlSign = 1 << 7,
    EncipherOnly = 1 << 8,
    DecipherOnly = 1 << 9,
}

/// An extension consisting of a list of names of the permitted key usages.
pub struct KeyUsage {
    flags: u16,
}

impl Default for KeyUsage {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyUsage {
    const fn set(&mut self, flag: KeyUsageFlag) -> &mut Self {
        self.flags |= flag as u16;
        self
    }

    const fn contains(&self, flag: KeyUsageFlag) -> bool {
        self.flags & flag as u16 != 0
    }

    /// Construct a new `KeyUsage` extension.
    #[must_use = "Configure or consume the returned builder or cryptographic state."]
    pub const fn new() -> Self {
        Self { flags: 0 }
    }

    /// Sets the `critical` flag to `true`. The extension will be critical.
    pub const fn critical(&mut self) -> &mut Self {
        self.set(KeyUsageFlag::Critical)
    }

    /// Sets the `digitalSignature` flag to `true`.
    pub const fn digital_signature(&mut self) -> &mut Self {
        self.set(KeyUsageFlag::DigitalSignature)
    }

    /// Sets the `nonRepudiation` flag to `true`.
    pub const fn non_repudiation(&mut self) -> &mut Self {
        self.set(KeyUsageFlag::NonRepudiation)
    }

    /// Sets the `keyEncipherment` flag to `true`.
    pub const fn key_encipherment(&mut self) -> &mut Self {
        self.set(KeyUsageFlag::KeyEncipherment)
    }

    /// Sets the `dataEncipherment` flag to `true`.
    pub const fn data_encipherment(&mut self) -> &mut Self {
        self.set(KeyUsageFlag::DataEncipherment)
    }

    /// Sets the `keyAgreement` flag to `true`.
    pub const fn key_agreement(&mut self) -> &mut Self {
        self.set(KeyUsageFlag::KeyAgreement)
    }

    /// Sets the `keyCertSign` flag to `true`.
    pub const fn key_cert_sign(&mut self) -> &mut Self {
        self.set(KeyUsageFlag::KeyCertSign)
    }

    /// Sets the `cRLSign` flag to `true`.
    pub const fn crl_sign(&mut self) -> &mut Self {
        self.set(KeyUsageFlag::CrlSign)
    }

    /// Sets the `encipherOnly` flag to `true`.
    pub const fn encipher_only(&mut self) -> &mut Self {
        self.set(KeyUsageFlag::EncipherOnly)
    }

    /// Sets the `decipherOnly` flag to `true`.
    pub const fn decipher_only(&mut self) -> &mut Self {
        self.set(KeyUsageFlag::DecipherOnly)
    }

    /// Return the `KeyUsage` extension as an `X509Extension`.
    ///
    /// # Errors
    ///
    /// No usage is selected, encipher-only or decipher-only is selected
    /// without key agreement, or native extension creation fails.
    pub fn build(&self) -> Result<X509Extension, ErrorStack> {
        let usages = self.flags >> 1;
        if usages == 0 {
            return Err(ErrorStack::internal_error_str("empty key usage"));
        }
        if !self.contains(KeyUsageFlag::KeyAgreement)
            && (self.contains(KeyUsageFlag::EncipherOnly)
                || self.contains(KeyUsageFlag::DecipherOnly))
        {
            return Err(ErrorStack::internal_error_str(
                "encipher-only and decipher-only require key agreement",
            ));
        }
        ffi::init();
        // SAFETY: the native allocator returns a new owned bit string;
        // each RFC 5280 bit index is nonnegative and within the usage mask.
        unsafe {
            let bits = Asn1BitString::from_ptr(cvt_p(ffi::ASN1_BIT_STRING_new())?);
            for bit in 0..9 {
                if usages & (1 << bit) != 0 {
                    cvt(ffi::ASN1_BIT_STRING_set_bit(bits.as_ptr(), bit, 1))?;
                }
            }
            X509Extension::new_internal(
                Nid::KEY_USAGE,
                self.contains(KeyUsageFlag::Critical),
                bits.as_ptr().cast(),
            )
        }
    }
}

/// An extension consisting of a list of usages indicating purposes
/// for which the certificate public key can be used for.
pub struct ExtendedKeyUsage {
    critical: bool,
    items: Vec<String>,
}

impl Default for ExtendedKeyUsage {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtendedKeyUsage {
    /// Construct a new `ExtendedKeyUsage` extension.
    #[must_use = "Configure or consume the returned builder or cryptographic state."]
    pub const fn new() -> Self {
        Self {
            critical: false,
            items: vec![],
        }
    }

    /// Sets the `critical` flag to `true`. The extension will be critical.
    pub const fn critical(&mut self) -> &mut Self {
        self.critical = true;
        self
    }

    /// Sets the `serverAuth` flag to `true`.
    pub fn server_auth(&mut self) -> &mut Self {
        self.other("serverAuth")
    }

    /// Sets the `clientAuth` flag to `true`.
    pub fn client_auth(&mut self) -> &mut Self {
        self.other("clientAuth")
    }

    /// Sets the `codeSigning` flag to `true`.
    pub fn code_signing(&mut self) -> &mut Self {
        self.other("codeSigning")
    }

    /// Sets the `timeStamping` flag to `true`.
    pub fn time_stamping(&mut self) -> &mut Self {
        self.other("timeStamping")
    }

    /// Sets the `msCodeInd` flag to `true`.
    pub fn ms_code_ind(&mut self) -> &mut Self {
        self.other("msCodeInd")
    }

    /// Sets the `msCodeCom` flag to `true`.
    pub fn ms_code_com(&mut self) -> &mut Self {
        self.other("msCodeCom")
    }

    /// Sets the `msCTLSign` flag to `true`.
    pub fn ms_ctl_sign(&mut self) -> &mut Self {
        self.other("msCTLSign")
    }

    /// Sets the `msSGC` flag to `true`.
    pub fn ms_sgc(&mut self) -> &mut Self {
        self.other("msSGC")
    }

    /// Sets the `msEFS` flag to `true`.
    pub fn ms_efs(&mut self) -> &mut Self {
        self.other("msEFS")
    }

    /// Sets the `nsSGC` flag to `true`.
    pub fn ns_sgc(&mut self) -> &mut Self {
        self.other("nsSGC")
    }

    /// Sets a flag not already defined.
    pub fn other(&mut self, other: &str) -> &mut Self {
        self.items.push(other.to_string());
        self
    }

    /// Return the `ExtendedKeyUsage` extension as an `X509Extension`.
    ///
    /// # Errors
    ///
    /// No usage is selected, an identifier cannot be parsed, or native extension creation fails.
    pub fn build(&self) -> Result<X509Extension, ErrorStack> {
        if self.items.is_empty() {
            return Err(ErrorStack::internal_error_str("empty extended key usage"));
        }
        let mut stack = Stack::new()?;
        for item in &self.items {
            stack.push(item.parse::<Asn1Object>()?)?;
        }
        // SAFETY: the stack contains live owned ASN.1 objects; its typed
        // native pointer stays valid throughout synchronous extension creation.
        unsafe {
            X509Extension::new_internal(Nid::EXT_KEY_USAGE, self.critical, stack.as_ptr().cast())
        }
    }
}

/// An extension that provides a means of identifying certificates that contain a
/// particular public key.
pub struct SubjectKeyIdentifier {
    critical: bool,
}

impl Default for SubjectKeyIdentifier {
    fn default() -> Self {
        Self::new()
    }
}

impl SubjectKeyIdentifier {
    /// Construct a new `SubjectKeyIdentifier` extension.
    #[must_use = "Configure or consume the returned builder or cryptographic state."]
    pub const fn new() -> Self {
        Self { critical: false }
    }

    /// Sets the `critical` flag to `true`. The extension will be critical.
    pub const fn critical(&mut self) -> &mut Self {
        self.critical = true;
        self
    }

    /// Return a `SubjectKeyIdentifier` extension as an `X509Extension`.
    ///
    /// # Errors
    ///
    /// Native extension creation fails for the supplied context.
    pub fn build(&self, ctx: &X509v3Context) -> Result<X509Extension, ErrorStack> {
        let mut value = String::new();
        let mut first = true;
        append(&mut value, &mut first, self.critical, "critical");
        append(&mut value, &mut first, true, "hash");
        X509Extension::new_nid(None, Some(ctx), Nid::SUBJECT_KEY_IDENTIFIER, &value)
    }
}

/// An extension that provides a means of identifying the public key corresponding
/// to the private key used to sign a CRL.
pub struct AuthorityKeyIdentifier {
    critical: bool,
    keyid: Option<bool>,
    issuer: Option<bool>,
}

impl Default for AuthorityKeyIdentifier {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthorityKeyIdentifier {
    /// Construct a new `AuthorityKeyIdentifier` extension.
    #[must_use = "Configure or consume the returned builder or cryptographic state."]
    pub const fn new() -> Self {
        Self {
            critical: false,
            keyid: None,
            issuer: None,
        }
    }

    /// Sets the `critical` flag to `true`. The extension will be critical.
    pub const fn critical(&mut self) -> &mut Self {
        self.critical = true;
        self
    }

    /// Sets the `keyid` flag.
    pub const fn keyid(&mut self, always: bool) -> &mut Self {
        self.keyid = Some(always);
        self
    }

    /// Sets the `issuer` flag.
    pub const fn issuer(&mut self, always: bool) -> &mut Self {
        self.issuer = Some(always);
        self
    }

    /// Return a `AuthorityKeyIdentifier` extension as an `X509Extension`.
    ///
    /// # Errors
    ///
    /// Native extension creation fails for the supplied context.
    pub fn build(&self, ctx: &X509v3Context) -> Result<X509Extension, ErrorStack> {
        let mut value = String::new();
        let mut first = true;
        append(&mut value, &mut first, self.critical, "critical");
        match self.keyid {
            Some(true) => append(&mut value, &mut first, true, "keyid:always"),
            Some(false) => append(&mut value, &mut first, true, "keyid"),
            None => {}
        }
        match self.issuer {
            Some(true) => append(&mut value, &mut first, true, "issuer:always"),
            Some(false) => append(&mut value, &mut first, true, "issuer"),
            None => {}
        }
        X509Extension::new_nid(None, Some(ctx), Nid::AUTHORITY_KEY_IDENTIFIER, &value)
    }
}

enum RustGeneralName {
    Dns(String),
    Email(String),
    Uri(String),
    Ip(IpAddr),
    Rid(String),
}

/// An extension that allows additional identities to be bound to the subject
/// of the certificate.
pub struct SubjectAlternativeName {
    critical: bool,
    items: Vec<RustGeneralName>,
}

impl Default for SubjectAlternativeName {
    fn default() -> Self {
        Self::new()
    }
}

impl SubjectAlternativeName {
    /// Construct a new `SubjectAlternativeName` extension.
    #[must_use = "Configure or consume the returned builder or cryptographic state."]
    pub const fn new() -> Self {
        Self {
            critical: false,
            items: vec![],
        }
    }

    /// Sets the `critical` flag to `true`. The extension will be critical.
    pub const fn critical(&mut self) -> &mut Self {
        self.critical = true;
        self
    }

    /// Adds an email name. Supply a nonempty ASCII address without control characters.
    pub fn email(&mut self, email: &str) -> &mut Self {
        self.items.push(RustGeneralName::Email(email.to_owned()));
        self
    }

    /// Adds a URI name. Supply a nonempty ASCII URI without control characters.
    pub fn uri(&mut self, uri: &str) -> &mut Self {
        self.items.push(RustGeneralName::Uri(uri.to_owned()));
        self
    }

    /// Adds a DNS name. Supply an ASCII name (use IDNA A-labels for internationalized names).
    pub fn dns(&mut self, dns: &str) -> &mut Self {
        self.items.push(RustGeneralName::Dns(dns.to_owned()));
        self
    }

    /// Sets the `rid` flag.
    pub fn rid(&mut self, rid: &str) -> &mut Self {
        self.items.push(RustGeneralName::Rid(rid.to_owned()));
        self
    }

    /// Adds an IPv4 or IPv6 subject alternative name.
    pub fn ip(&mut self, ip: IpAddr) -> &mut Self {
        self.items.push(RustGeneralName::Ip(ip));
        self
    }

    /// Return a `SubjectAlternativeName` extension as an `X509Extension`.
    ///
    /// # Errors
    ///
    /// No name is supplied, an alternative name has an invalid encoding or
    /// object identifier, or native extension construction fails.
    pub fn build(&self) -> Result<X509Extension, ErrorStack> {
        if self.items.is_empty() {
            return Err(ErrorStack::internal_error_str(
                "empty subject alternative name",
            ));
        }
        let mut stack = Stack::new()?;
        for item in &self.items {
            let gn = match item {
                RustGeneralName::Dns(s) => GeneralName::new_dns(s.as_bytes())?,
                RustGeneralName::Email(s) => GeneralName::new_email(s.as_bytes())?,
                RustGeneralName::Uri(s) => GeneralName::new_uri(s.as_bytes())?,
                RustGeneralName::Ip(ip) => GeneralName::new_ip(*ip)?,
                RustGeneralName::Rid(s) => GeneralName::new_rid(s.parse::<Asn1Object>()?)?,
            };
            stack.push(gn)?;
        }

        // SAFETY: all native general names remain owned by the live stack
        // until extension construction has completed synchronously.
        unsafe {
            X509Extension::new_internal(Nid::SUBJECT_ALT_NAME, self.critical, stack.as_ptr().cast())
        }
    }
}

fn append(value: &mut String, first: &mut bool, should: bool, element: &str) {
    if !should {
        return;
    }

    if !*first {
        value.push(',');
    }
    *first = false;
    value.push_str(element);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::Asn1Type;

    #[test]
    fn typed_constraints_preserve_unsigned_path_length() {
        assert!(BasicConstraints::new().pathlen(0).build().is_err());
        for pathlen in [0, 127, 128, u32::MAX] {
            let typed = BasicConstraints::new()
                .critical()
                .ca()
                .pathlen(pathlen)
                .build()
                .unwrap();
            let legacy = X509Extension::new_nid(
                None,
                None,
                Nid::BASIC_CONSTRAINTS,
                &format!("critical,CA:TRUE,pathlen:{pathlen}"),
            )
            .unwrap();
            assert_eq!(typed.to_der().unwrap(), legacy.to_der().unwrap());
        }
        let integer = Asn1Integer::from_u64(u64::MAX).unwrap();
        assert_eq!(
            integer.to_der_contents().unwrap(),
            [0, 255, 255, 255, 255, 255, 255, 255, 255]
        );
    }

    #[test]
    fn typed_key_usage_has_canonical_bit_order_and_rejects_invalid_flags() {
        assert!(KeyUsage::new().build().is_err());
        assert!(KeyUsage::new().critical().build().is_err());
        assert!(KeyUsage::new().encipher_only().build().is_err());
        assert!(KeyUsage::new().decipher_only().build().is_err());
        let usage = KeyUsage::new()
            .critical()
            .digital_signature()
            .key_agreement()
            .encipher_only()
            .decipher_only()
            .build()
            .unwrap();
        assert_eq!(
            usage.to_der().unwrap().as_slice(),
            b"\x30\x0f\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x05\x03\x03\x07\x89\x80"
        );
        assert!(ExtendedKeyUsage::new().build().is_err());
    }

    #[test]
    fn alternative_names_require_valid_ia5_encoding_and_typed_addresses() {
        assert!(SubjectAlternativeName::new().build().is_err());
        for invalid in ["", "café.example", "name\0.example", "name\n.example"] {
            assert!(SubjectAlternativeName::new().dns(invalid).build().is_err());
            assert!(
                SubjectAlternativeName::new()
                    .email(invalid)
                    .build()
                    .is_err()
            );
            assert!(SubjectAlternativeName::new().uri(invalid).build().is_err());
            let raw =
                GeneralName::new(ffi::GEN_DNS, Asn1Type::IA5STRING, invalid.as_bytes()).unwrap();
            assert!(raw.dnsname().is_none());
        }
        for address in [
            IpAddr::from([127, 0, 0, 1]),
            IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
        ] {
            let name = GeneralName::new_ip(address).unwrap();
            assert_eq!(name.ip_address(), Some(address));
            assert_eq!(format!("{:?}", &*name), address.to_string());
            assert!(SubjectAlternativeName::new().ip(address).build().is_ok());
        }
        let malformed =
            GeneralName::new(ffi::GEN_IPADD, Asn1Type::OCTET_STRING, &[1, 2, 3]).unwrap();
        assert!(malformed.ip_address().is_none());
    }

    #[test]
    fn all_key_usage_setters_select_distinct_bits() {
        let setters: [fn(&mut KeyUsage) -> &mut KeyUsage; 10] = [
            KeyUsage::critical,
            KeyUsage::digital_signature,
            KeyUsage::non_repudiation,
            KeyUsage::key_encipherment,
            KeyUsage::data_encipherment,
            KeyUsage::key_agreement,
            KeyUsage::key_cert_sign,
            KeyUsage::crl_sign,
            KeyUsage::encipher_only,
            KeyUsage::decipher_only,
        ];
        let mut usage = KeyUsage::new();
        assert_eq!(usage.flags, 0);
        for (index, set) in setters.into_iter().enumerate() {
            set(&mut usage);
            assert_eq!(usage.flags, (1u16 << (index + 1)) - 1);
        }
        assert!(usage.contains(KeyUsageFlag::Critical));
        assert!(usage.contains(KeyUsageFlag::DecipherOnly));
    }
}
