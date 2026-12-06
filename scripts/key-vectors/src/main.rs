use slh_dsa::{Sha2_128s, SigningKey, VerifyingKey};
use signature::Verifier;
fn main() {
    let seed: Vec<u8> = (0u8..48).collect();
    let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&seed[..16], &seed[16..32], &seed[32..]);
    let vk: VerifyingKey<Sha2_128s> = sk.as_ref().clone();
    let msg = b"grov-auth-v1\nhost grov.sh\nexample";
    let sig = sk.try_sign_with_context(msg, &[], None).unwrap();
    let sigb = sig.to_bytes();
    let hedged = sk.try_sign_with_context(msg, &[], Some(&[0x5au8;16])).unwrap().to_bytes();
    vk.try_verify_with_context(msg, &[], &sig).unwrap();
    let t = std::time::Instant::now();
    let _ = sk.try_sign_with_context(msg, &[], None).unwrap();
    eprintln!("rust sign took {:?}", t.elapsed());
    // ed25519
    let ek = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    use ed25519_dalek::Signer;
    let esig = ek.sign(msg);
    // p256: fixed key, verify-only vector
    let pk = p256::ecdsa::SigningKey::from_bytes(&[9u8; 32].into()).unwrap();
    let psig: p256::ecdsa::Signature = signature::Signer::sign(&pk, msg);
    let ppub = pk.verifying_key().to_encoded_point(false);
    pk.verifying_key().verify(msg, &psig).unwrap();
    println!("{{");
    println!("  \"message\": \"{}\",", hex::encode(msg));
    println!("  \"slhDsa\": {{\"seed\": \"{}\", \"publicKey\": \"{}\", \"deterministicSignature\": \"{}\", \"randomizer\": \"{}\", \"hedgedSignature\": \"{}\"}},", hex::encode(&seed), hex::encode(vk.to_bytes()), hex::encode(sigb.as_slice()), hex::encode([0x5au8;16]), hex::encode(hedged.as_slice()));
    println!("  \"ed25519\": {{\"seed\": \"{}\", \"publicKey\": \"{}\", \"signature\": \"{}\"}},", hex::encode([7u8;32]), hex::encode(ek.verifying_key().to_bytes()), hex::encode(esig.to_bytes()));
    println!("  \"p256\": {{\"privateKey\": \"{}\", \"publicKey\": \"{}\", \"signature\": \"{}\"}}", hex::encode([9u8;32]), hex::encode(ppub.as_bytes()), hex::encode(psig.to_bytes()));
    println!("}}");
}
