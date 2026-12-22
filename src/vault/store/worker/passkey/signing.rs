//! Only Website Login credentials use this signer. The persisted secret is
//! a 32-byte ML-DSA seed or a fixed-width, big-endian P-384 scalar.
use aws_lc_rs::{
    encoding::{AsBigEndian, AsDer},
    rand::SystemRandom,
    signature::{
        ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_44_SIGNING,
        ML_DSA_65_SIGNING, PqdsaKeyPair,
    },
};
use coset::{CoseKey, CoseKeyBuilder, MlDsaVariant, iana::EllipticCurve};
use sec1::{
    EcParameters, EcPrivateKey,
    der::{Encode, asn1::ObjectIdentifier},
};
use zeroize::Zeroizing;

use super::{Algorithm, VaultError, VaultResult};

const SCALAR_BYTES: usize = 48;
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

pub(super) fn key_len(algorithm: Algorithm) -> usize {
    match algorithm {
        Algorithm::MlDsa44 | Algorithm::MlDsa65 => 32,
        Algorithm::Es384 | Algorithm::Esp384 => SCALAR_BYTES,
    }
}

/// Write the secret directly into the protected record and return only the
/// two public encodings WebAuthn needs (COSE and SubjectPublicKeyInfo).
pub(super) fn generate(algorithm: Algorithm, secret: &mut [u8]) -> VaultResult<(CoseKey, Vec<u8>)> {
    if secret.len() != key_len(algorithm) {
        return Err(VaultError::Crypto);
    }
    let (builder, der) = match algorithm {
        Algorithm::MlDsa44 | Algorithm::MlDsa65 => {
            getrandom::fill(secret)?;
            let (variant, key) = ml_dsa_key(algorithm, secret)?;
            let public = key.public_key();
            (
                CoseKeyBuilder::new_mldsa_pub_key(variant, public.as_ref().to_vec()),
                public.as_der(),
            )
        }
        Algorithm::Es384 | Algorithm::Esp384 => {
            let key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)
                .map_err(|_| VaultError::Crypto)?;
            let scalar = key
                .private_key()
                .as_be_bytes()
                .map_err(|_| VaultError::Crypto)?;
            secret.copy_from_slice(scalar.as_ref());
            let public = key.public_key();
            (
                CoseKeyBuilder::new_ec2_pub_key_sec1_octet_string(
                    EllipticCurve::P_384,
                    public.as_ref(),
                )
                .map_err(|_| VaultError::Crypto)?
                .algorithm(algorithm.cose()),
                public.as_der(),
            )
        }
    };
    Ok((
        builder.build(),
        der.map_err(|_| VaultError::Crypto)?.as_ref().to_vec(),
    ))
}

fn ml_dsa_key(algorithm: Algorithm, seed: &[u8]) -> VaultResult<(MlDsaVariant, PqdsaKeyPair)> {
    let (variant, signing) = match algorithm {
        Algorithm::MlDsa44 => (MlDsaVariant::MlDsa44, &ML_DSA_44_SIGNING),
        Algorithm::MlDsa65 => (MlDsaVariant::MlDsa65, &ML_DSA_65_SIGNING),
        Algorithm::Es384 | Algorithm::Esp384 => return Err(VaultError::Crypto),
    };
    let key = PqdsaKeyPair::from_seed(signing, seed).map_err(|_| VaultError::Crypto)?;
    Ok((variant, key))
}

pub(super) fn p384_key(secret: &[u8]) -> VaultResult<EcdsaKeyPair> {
    let invalid = || VaultError::InvalidData("invalid P-384 passkey scalar".into());
    if secret.len() != SCALAR_BYTES {
        return Err(invalid());
    }
    // AWS-LC derives and validates the public point when it is omitted from
    // this temporary RFC 5915 key. Never persist the DER or an extra point.
    let key = EcPrivateKey {
        private_key: secret,
        parameters: Some(EcParameters::NamedCurve(SECP384R1)),
        public_key: None,
    };
    let mut buffer = Zeroizing::new([0u8; 64]);
    let der = key
        .encode_to_slice(&mut *buffer)
        .map_err(|_| VaultError::Crypto)?;
    EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, der).map_err(|_| invalid())
}

pub(super) fn sign(algorithm: Algorithm, secret: &[u8], message: &[u8]) -> VaultResult<Vec<u8>> {
    match algorithm {
        Algorithm::MlDsa44 | Algorithm::MlDsa65 => {
            let (_, key) = ml_dsa_key(algorithm, secret)?;
            let mut signature = vec![0; key.algorithm().signature_len()];
            let written = key
                .sign(message, &mut signature)
                .map_err(|_| VaultError::Crypto)?;
            if written != signature.len() {
                return Err(VaultError::Crypto);
            }
            Ok(signature)
        }
        Algorithm::Es384 | Algorithm::Esp384 => p384_key(secret)?
            .sign(&SystemRandom::new(), message)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|_| VaultError::Crypto),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{
        ECDSA_P384_SHA384_ASN1, ML_DSA_44, ML_DSA_65, PqdsaVerificationAlgorithm,
        VerificationAlgorithm as _,
    };
    use ml_dsa::{
        Keypair, MlDsa44, MlDsa65, MlDsaParams, Seed, SignatureEncoding, Signer, Verifier,
    };
    use p384::{
        ecdsa::{DerSignature, SigningKey},
        pkcs8::EncodePublicKey,
    };

    // WebAuthn signs the 37-byte authenticator data followed by SHA-256(clientDataJSON).
    const MESSAGE: &[u8; 69] = &[0xa5; 69];

    #[test]
    fn ml_dsa_interoperates_with_rustcrypto() {
        check_ml_dsa::<MlDsa44>(Algorithm::MlDsa44, &ML_DSA_44);
        check_ml_dsa::<MlDsa65>(Algorithm::MlDsa65, &ML_DSA_65);
    }

    fn check_ml_dsa<P: MlDsaParams>(algorithm: Algorithm, verifier: &PqdsaVerificationAlgorithm)
    where
        ml_dsa::VerifyingKey<P>: EncodePublicKey,
    {
        let mut seed = Seed::default();
        let (cose, der) = generate(algorithm, &mut seed).unwrap();
        let reference = ml_dsa::SigningKey::<P>::from_seed(&seed);
        let public = reference.verifying_key();
        assert_eq!(der, public.to_public_key_der().unwrap().as_bytes());
        let raw = cose.params[0].1.as_bytes().unwrap();
        assert_eq!(raw.as_slice(), public.encode().as_slice());

        let signature = sign(algorithm, &seed, MESSAGE).unwrap();
        public
            .verify(MESSAGE, &signature.as_slice().try_into().unwrap())
            .unwrap();
        let reference_signature = reference.sign(MESSAGE).to_bytes();
        verifier
            .verify_sig(raw, MESSAGE, &reference_signature)
            .unwrap();
    }

    #[test]
    fn both_p384_identifiers_interoperate_with_rustcrypto() {
        for algorithm in [Algorithm::Es384, Algorithm::Esp384] {
            let mut scalar = [0; 48];
            let (cose, der) = generate(algorithm, &mut scalar).unwrap();
            let reference = SigningKey::from_slice(&scalar).unwrap();
            let public = reference.verifying_key();
            assert_eq!(der, public.to_public_key_der().unwrap().as_bytes());
            assert_eq!(cose.alg, Some(coset::Algorithm::Assigned(algorithm.cose())));
            let point = cose.to_sec1_octet_string().unwrap();
            assert_eq!(point, public.to_sec1_point(false).as_bytes());

            let signature = sign(algorithm, &scalar, MESSAGE).unwrap();
            public
                .verify(MESSAGE, &DerSignature::from_bytes(&signature).unwrap())
                .unwrap();
            let reference_signature: DerSignature = reference.sign(MESSAGE);
            ECDSA_P384_SHA384_ASN1
                .verify_sig(&point, MESSAGE, reference_signature.as_bytes())
                .unwrap();
        }
    }

    #[test]
    fn rejects_invalid_secrets_and_accepts_fixed_width_scalars_with_leading_zeros() {
        for invalid in [&[0; 48][..], &[0xff; 48], &[1; 47], &[1; 49]] {
            assert!(p384_key(invalid).is_err());
        }
        let mut scalar = [0; 48];
        scalar[47] = 1;
        let key = p384_key(&scalar).unwrap();
        assert_eq!(key.private_key().as_be_bytes().unwrap().as_ref(), scalar);
        for algorithm in [Algorithm::MlDsa44, Algorithm::MlDsa65] {
            assert!(sign(algorithm, &[1; 31], MESSAGE).is_err());
            assert!(sign(algorithm, &[1; 33], MESSAGE).is_err());
        }
    }
}
