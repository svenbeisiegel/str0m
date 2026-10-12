//! Self-signed DTLS certificates with RustCrypto only.
//!
//! dimpl's `rcgen` feature would generate them with rcgen on aws-lc-rs, which
//! pulls C code into an otherwise pure Rust backend.

use std::str::FromStr;
use std::time::Duration;

use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePrivateKey;
use str0m_proto::crypto::dtls::DtlsCert;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::Encode;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoRef};
use x509_cert::time::Validity;

/// How long a generated certificate is valid.
const VALIDITY: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// An ECDSA P-256 certificate valid for a year, like dimpl's rcgen-based one:
/// subject `CN=DTLS Peer, O=DTLS`, a random serial number, not a CA. The
/// private key is PKCS#8 DER.
pub(crate) fn generate() -> Option<DtlsCert> {
    let key = random_key()?;
    let public_key = SubjectPublicKeyInfo::from_key(key.verifying_key()).ok()?;
    let subject = Name::from_str("CN=DTLS Peer,O=DTLS").ok()?;

    // Unique across processes and machines (Firefox rejects repeated serial
    // numbers, see str0m#517); positive, as DER integers are signed.
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).ok()?;
    serial[0] &= 0x7f;
    let serial = SerialNumber::new(&serial).ok()?;

    let validity = Validity::from_now(VALIDITY).ok()?;
    let builder =
        CertificateBuilder::new(SelfSigned { subject }, serial, validity, public_key).ok()?;
    let certificate = builder.build::<_, DerSignature>(&key).ok()?.to_der().ok()?;
    let private_key = key.to_pkcs8_der().ok()?.as_bytes().to_vec();
    Some(DtlsCert {
        certificate,
        private_key,
    })
}

/// A P-256 private key from the operating system's random source.
fn random_key() -> Option<SigningKey> {
    // A 32-byte string is a valid scalar unless it is zero or not below the
    // group order, a chance of about 2^-32 per draw.
    for _ in 0..8 {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).ok()?;
        if let Ok(key) = SigningKey::from_slice(&bytes) {
            return Some(key);
        }
    }
    None
}

/// A self-signed end-entity certificate: issuer and subject are the same
/// name, basic constraints say "not a CA" and the key signs (digital
/// signature and non-repudiation, as x509-cert 0.2's `Profile::Leaf`).
struct SelfSigned {
    subject: Name,
}

impl BuilderProfile for SelfSigned {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut extensions: Vec<Extension> = Vec::new();
        let basic_constraints = BasicConstraints {
            ca: false,
            path_len_constraint: None,
        };
        extensions.push(basic_constraints.to_extension(tbs.subject(), &extensions)?);
        let key_usage = KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation);
        extensions.push(key_usage.to_extension(tbs.subject(), &extensions)?);
        Ok(extensions)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::DecodePrivateKey;
    use x509_cert::Certificate;
    use x509_cert::der::Decode;

    #[test]
    fn generates_a_self_signed_p256_certificate() {
        let cert = generate().expect("a certificate");
        let parsed = Certificate::from_der(&cert.certificate).expect("valid DER");
        let tbs = parsed.tbs_certificate();
        assert_eq!(tbs.subject().to_string(), "CN=DTLS Peer,O=DTLS");
        assert_eq!(tbs.issuer(), tbs.subject());
        assert_eq!(
            tbs.signature().oid,
            x509_cert::der::oid::db::rfc5912::ECDSA_WITH_SHA_256
        );

        // Signed by the key that comes with it.
        let key = SigningKey::from_pkcs8_der(&cert.private_key).expect("PKCS#8 key");
        let verifying = *key.verifying_key();
        let signature = DerSignature::try_from(parsed.signature().raw_bytes()).unwrap();
        verifying
            .verify(&tbs.to_der().unwrap(), &signature)
            .expect("self-signed");

        // A new serial number every time.
        let other = Certificate::from_der(&generate().unwrap().certificate).unwrap();
        assert_ne!(
            other.tbs_certificate().serial_number(),
            tbs.serial_number()
        );
    }
}
