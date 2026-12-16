//! The household's certificates. The hub's CA issues to exactly two kinds of subject, and each certificate can do one
//! thing (decided 2026-12-06 and 2026-12-15):
//!
//! - **The hub**: a server certificate for the fixed name `HUB_NAME`, never a client one. The hub issues itself a new
//!   one, with a new key, every time it starts, so nothing about it needs renewing or protecting at rest but the CA.
//! - **A host**: a client certificate, never a server one, naming the host, issued at enrolment for a key that the host
//!   generated and never sends.
//!
//! A host's certificate therefore cannot pass as the hub's, because it lacks both the hub's name and the server-auth
//! purpose, and the hub's cannot pass as a host's. A host trusts only this CA, so no public CA can stand in for the
//! hub. Removing a host is the hub forgetting it; a CA that issues only to itself needs no revocation list.
//!
//! Every key is Ed25519, classical like the fleet's ssh keys, while the key exchange is post-quantum (`policy`): a
//! recorded session cannot be decrypted later, and forging a signature takes a quantum computer in the moment.

use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// The name the hub's certificate carries and every host checks, whatever address it reached the hub at. `.invalid`
/// can never resolve, so it names the role, not a machine (RFC 6761).
pub const HUB_NAME: &str = "hub.vigilant-canine.invalid";

const CA_NAME: &str = "Vigilant Canine household CA";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const CA_LIFETIME: Duration = Duration::from_secs(30 * 365 * 24 * 60 * 60);
const HUB_LIFETIME: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// A host has no way yet to renew its certificate, so it lasts as long as a machine does. A host whose certificate
/// lapses goes quiet, which the hub reports as silence.
const HOST_LIFETIME: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);

#[derive(Debug)]
pub struct PkiError(String);

impl std::fmt::Display for PkiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PkiError {}

impl From<rcgen::Error> for PkiError {
    fn from(e: rcgen::Error) -> Self {
        PkiError(e.to_string())
    }
}

/// An Ed25519 key pair, kept as PKCS#8.
pub struct Key(KeyPair);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

impl Key {
    pub fn generate() -> Result<Self, PkiError> {
        Ok(Key(KeyPair::generate_for(&PKCS_ED25519)?))
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<Self, PkiError> {
        let der = PrivatePkcs8KeyDer::from(der.to_vec());
        Ok(Key(KeyPair::from_pkcs8_der_and_sign_algo(&der, &PKCS_ED25519)?))
    }

    pub fn pkcs8(&self) -> Vec<u8> {
        self.0.serialize_der()
    }

    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8()))
    }

    /// The raw 32-byte public key: what a host sends at enrolment.
    pub fn public(&self) -> PublicKey {
        let raw = self.0.public_key_raw();
        PublicKey(raw.try_into().expect("an Ed25519 public key is 32 bytes"))
    }
}

/// An Ed25519 public key, raw.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKeyData for PublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

/// The household CA: its key, which only the hub holds, and its certificate, which every host holds.
pub struct Ca {
    key: KeyPair,
    cert: CertificateDer<'static>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ca(..)")
    }
}

/// The CA's parameters. Fixed, so that the issuer of every certificate can be rebuilt from the key alone, without
/// parsing the CA's own certificate.
fn ca_params(now: SystemTime) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = name(CA_NAME);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    p.not_before = (now - DAY).into();
    p.not_after = (now + CA_LIFETIME).into();
    p.serial_number = Some(serial());
    p
}

fn name(common: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common);
    dn
}

fn serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).expect("the system's random number generator works");
    // Positive, as RFC 5280 requires of a serial.
    bytes[0] &= 0x7f;
    SerialNumber::from_slice(&bytes)
}

fn leaf(common: &str, purpose: ExtendedKeyUsagePurpose, lifetime: Duration) -> CertificateParams {
    let now = SystemTime::now();
    let mut p = CertificateParams::default();
    p.distinguished_name = name(common);
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![purpose];
    p.not_before = (now - DAY).into();
    p.not_after = (now + lifetime).into();
    p.serial_number = Some(serial());
    p.use_authority_key_identifier_extension = true;
    p
}

impl Ca {
    /// A new CA, for a new hub.
    pub fn create() -> Result<Self, PkiError> {
        let key = KeyPair::generate_for(&PKCS_ED25519)?;
        let cert = ca_params(SystemTime::now()).self_signed(&key)?;
        Ok(Ca {
            key,
            cert: cert.der().clone(),
        })
    }

    /// The CA as the hub stored it.
    pub fn load(key_pkcs8: &[u8], cert: &[u8]) -> Result<Self, PkiError> {
        let der = PrivatePkcs8KeyDer::from(key_pkcs8.to_vec());
        Ok(Ca {
            key: KeyPair::from_pkcs8_der_and_sign_algo(&der, &PKCS_ED25519)?,
            cert: CertificateDer::from(cert.to_vec()),
        })
    }

    pub fn key_pkcs8(&self) -> Vec<u8> {
        self.key.serialize_der()
    }

    pub fn cert(&self) -> &CertificateDer<'static> {
        &self.cert
    }

    fn issuer(&self) -> Issuer<'static, &KeyPair> {
        Issuer::new(ca_params(SystemTime::now()), &self.key)
    }

    /// A server certificate for the hub, for a key made for it now.
    pub fn issue_hub(&self) -> Result<(CertificateDer<'static>, Key), PkiError> {
        let key = Key::generate()?;
        let mut params = leaf("Vigilant Canine hub", ExtendedKeyUsagePurpose::ServerAuth, HUB_LIFETIME);
        params.subject_alt_names = vec![rcgen::SanType::DnsName(HUB_NAME.try_into()?)];
        let cert = params.signed_by(&key.0, &self.issuer())?;
        Ok((cert.der().clone(), key))
    }

    /// A client certificate for the host `name`, for the public key it sent.
    pub fn issue_host(&self, name: &str, key: &PublicKey) -> Result<CertificateDer<'static>, PkiError> {
        let params = leaf(name, ExtendedKeyUsagePurpose::ClientAuth, HOST_LIFETIME);
        Ok(params.signed_by(key, &self.issuer())?.der().clone())
    }
}

/// The SHA-256 of a certificate: how the hub knows an enrolled host.
pub fn fingerprint(cert: &CertificateDer<'_>) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert);
    digest.as_ref().try_into().expect("SHA-256 is 32 bytes")
}

/// Whether `name` may name a host: one DNS label, lower case, as a hostname is.
pub fn valid_host_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ca_survives_being_stored() {
        let ca = Ca::create().unwrap();
        let again = Ca::load(&ca.key_pkcs8(), ca.cert()).unwrap();
        assert_eq!(again.cert(), ca.cert());
        assert_eq!(again.key_pkcs8(), ca.key_pkcs8());
    }

    #[test]
    fn a_key_survives_being_stored() {
        let key = Key::generate().unwrap();
        assert_eq!(Key::from_pkcs8(&key.pkcs8()).unwrap().public(), key.public());
    }

    #[test]
    fn host_names_are_single_lower_case_labels() {
        for ok in ["dev-sys", "laptop2", "a"] {
            assert!(valid_host_name(ok), "{ok}");
        }
        for bad in ["", "Dev", "a.b", "-a", "a-", "a b", "ü", &"a".repeat(64)] {
            assert!(!valid_host_name(bad), "{bad}");
        }
    }
}
