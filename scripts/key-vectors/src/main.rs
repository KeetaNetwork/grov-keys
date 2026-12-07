//! ML-DSA-65 (FIPS 204) from a fixed seed ξ, signed deterministically with an empty context, and a
//! P-256 key with an ECDSA SHA-256 signature, as JSON for GrovKeysKit's tests.
use ml_dsa::{Keypair, MlDsa65, SigningKey};
use signature::Verifier;

fn main() {
    let message = b"grov-auth-v1\nhost grov.sh\nexample";

    let xi = [0x42u8; 32];
    let ml = SigningKey::<MlDsa65>::from_seed(&xi.into());
    let ml_public = ml.verifying_key();
    let ml_signature = ml.expanded_key().sign_deterministic(message, &[]).unwrap();
    assert!(ml_public.verify_with_context(message, &[], &ml_signature));

    let p = p256::ecdsa::SigningKey::from_bytes(&[9u8; 32].into()).unwrap();
    let p_signature: p256::ecdsa::Signature = signature::Signer::sign(&p, message);
    p.verifying_key().verify(message, &p_signature).unwrap();

    println!("{{");
    println!("  \"message\": \"{}\",", hex::encode(message));
    println!(
        "  \"mlDsa65\": {{\"seed\": \"{}\", \"publicKey\": \"{}\", \"signature\": \"{}\"}},",
        hex::encode(xi),
        hex::encode(ml_public.encode()),
        hex::encode(ml_signature.encode())
    );
    println!(
        "  \"p256\": {{\"privateKey\": \"{}\", \"publicKey\": \"{}\", \"signature\": \"{}\"}}",
        hex::encode([9u8; 32]),
        hex::encode(p.verifying_key().to_encoded_point(false).as_bytes()),
        hex::encode(p_signature.to_bytes())
    );
    println!("}}");
}
