// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The store key's self-signed certificate (spec 0066 S1.1), built from
//! x509-cert's types and signed by whoever holds the key: the device
//! (`HardwarePiv`) or the simulated one (`VirtualPiv`).
//!
//! The certificate is the one rcgen 0.13 made before (the fixture
//! `tests/fixtures/rcgen-certificates.tsv` holds them): X.509 v3, serial
//! the first 20 bytes of SHA-256 of the public key point (top bit
//! cleared), ECDSA with SHA-256, issuer and subject the same name, valid
//! from 2000-01-01 to 9999-12-31, no extensions.

use anyhow::{anyhow, Context as _, Result};
use der::asn1::{
    Any, BitString, GeneralizedTime, ObjectIdentifier, SetOfVec, UtcTime, Utf8StringRef,
};
use der::{DateTime, Decode, Encode};
use p256::pkcs8::EncodePublicKey;
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::certificate::{Certificate, TbsCertificate, Version};
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

/// ecdsa-with-SHA256 (RFC 5758), without parameters.
const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const ORGANIZATION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");
const ORGANIZATIONAL_UNIT: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.11");

/// A `/`-separated subject such as `"CN=foo/O=bar"`, as a name: `CN`, `O`
/// and `OU` are kept, other parts dropped.  Each kind of attribute appears
/// once, where it first appears, with the last value given for it.
pub(crate) fn subject_name(subject: &str) -> Result<Name> {
    let mut parts: Vec<(ObjectIdentifier, &str)> = Vec::new();
    for part in subject.split('/').filter(|s| !s.is_empty()) {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let oid = match key.trim() {
            "CN" => COMMON_NAME,
            "O" => ORGANIZATION,
            "OU" => ORGANIZATIONAL_UNIT,
            _ => continue,
        };
        match parts.iter_mut().find(|(o, _)| *o == oid) {
            Some(entry) => entry.1 = value.trim(),
            None => parts.push((oid, value.trim())),
        }
    }
    let mut rdns = Vec::with_capacity(parts.len());
    for (oid, value) in parts {
        let value = Any::encode_from(&Utf8StringRef::new(value)?)?;
        let mut set = SetOfVec::new();
        set.insert(AttributeTypeAndValue { oid, value })?;
        rdns.push(RelativeDistinguishedName(set));
    }
    Ok(RdnSequence(rdns))
}

/// A self-signed certificate for the P-256 key whose public point is
/// `public_point` (65 bytes, uncompressed), as DER.  `sign` gets the DER
/// of the to-be-signed part and returns its ECDSA signature (SHA-256), as
/// DER.
pub(crate) fn self_signed_p256(
    subject: &str,
    public_point: &[u8],
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let public_key = p256::PublicKey::from_sec1_bytes(public_point)
        .map_err(|_| anyhow!("not a P-256 public key"))?;
    let spki_der = public_key
        .to_public_key_der()
        .map_err(|e| anyhow!("public key: {e}"))?;
    let subject_public_key_info = SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes())?;

    let hash = Sha256::digest(public_point);
    let mut serial = hash[..20].to_vec();
    serial[0] &= 0x7f;

    let algorithm = AlgorithmIdentifierOwned {
        oid: ECDSA_WITH_SHA256,
        parameters: None,
    };
    let name = subject_name(subject)?;
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&serial)?,
        signature: algorithm.clone(),
        issuer: name.clone(),
        validity: Validity {
            not_before: Time::UtcTime(UtcTime::from_date_time(DateTime::new(
                2000, 1, 1, 0, 0, 0,
            )?)?),
            not_after: Time::GeneralTime(GeneralizedTime::from_date_time(DateTime::new(
                9999, 12, 31, 0, 0, 0,
            )?)),
        },
        subject: name,
        subject_public_key_info,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    let tbs_der = tbs.to_der()?;
    let signature = sign(&tbs_der).context("signing the certificate")?;
    let certificate = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(&signature)?,
    };
    Ok(certificate.to_der()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::{Signer, Verifier};
    use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};

    /// The fixture's key: the scalar is SHA-256 of a fixed text.
    fn fixture_key() -> SigningKey {
        let scalar = Sha256::digest(b"yb spec 0066 certificate fixture");
        SigningKey::from_slice(&scalar).unwrap()
    }

    /// The part of a certificate that is signed, as DER.
    fn tbs_of(der: &[u8]) -> Vec<u8> {
        Certificate::from_der(der)
            .unwrap()
            .tbs_certificate
            .to_der()
            .unwrap()
    }

    /// What rcgen 0.13 made, for each subject (spec 0066 S1.1): the same
    /// to-be-signed part, and a signature that verifies.
    #[test]
    fn the_certificate_is_the_one_rcgen_made() {
        let fixture = include_str!("../../tests/fixtures/rcgen-certificates.tsv");
        let key = fixture_key();
        let verifying = VerifyingKey::from(&key);
        let point = verifying.to_encoded_point(false);
        let mut count = 0;
        for line in fixture.lines() {
            let (subject, rcgen_hex) = line.split_once('\t').unwrap();
            let rcgen_der = hex::decode(rcgen_hex).unwrap();
            let ours = self_signed_p256(subject, point.as_bytes(), |tbs| {
                let signature: DerSignature = key.sign(tbs);
                Ok(signature.as_bytes().to_vec())
            })
            .unwrap();
            assert_eq!(tbs_of(&ours), tbs_of(&rcgen_der), "subject {subject:?}");

            let certificate = Certificate::from_der(&ours).unwrap();
            let signature = DerSignature::from_bytes(certificate.signature.raw_bytes()).unwrap();
            verifying.verify(&tbs_of(&ours), &signature).unwrap();
            count += 1;
        }
        assert_eq!(count, 6);
    }

    #[test]
    fn a_bad_point_is_refused() {
        assert!(self_signed_p256("CN=x", &[4; 65], |_| Ok(vec![])).is_err());
    }
}
