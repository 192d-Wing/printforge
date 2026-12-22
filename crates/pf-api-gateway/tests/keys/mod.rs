// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Key pairs for session tokens in tests.

use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jsonwebtoken::{DecodingKey, EncodingKey};

/// Generate a P-384 key pair: the private key, then the public key as the
/// server loads it.
pub fn generate_test_keys() -> (EncodingKey, DecodingKey) {
    let pair = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).expect("keygen");
    let private = pair.to_pkcs8v1().expect("private key");
    let public: PublicKeyX509Der<'_> = pair.public_key().as_der().expect("public key");
    (
        EncodingKey::from_ec_pem(pem("PRIVATE KEY", private.as_ref()).as_bytes())
            .expect("encoding key"),
        pf_auth::jwt::verifying_key(pem("PUBLIC KEY", public.as_ref()).as_bytes())
            .expect("decoding key"),
    )
}

fn pem(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        STANDARD.encode(der)
    )
}
