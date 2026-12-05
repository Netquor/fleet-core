//! Times CA generation at each size (run with `--nocapture`); it is the evidence for the default key size.

use fc_pki::*;
use std::time::Instant;
use time::OffsetDateTime;

#[test]
#[ignore = "timing only: cargo test -p fc-pki --test keygen_time -- --ignored --nocapture"]
fn ca_generation_times() {
    for bits in [2048, 3072, 4096] {
        let mut times = Vec::new();
        for _ in 0..if bits == 4096 { 3 } else { 5 } {
            let t = Instant::now();
            let id = generate_ca_with_bits("Time CA", "Example", 10, OffsetDateTime::now_utc(), bits).unwrap();
            times.push(t.elapsed());
            let ca = id.open_with_min_bits(2048).unwrap();
            let _ = ca;
        }
        // One enrollment costs one private-key operation (unwrapping the request key) and two signatures.
        use rand_core::OsRng;
        use rsa::pkcs8::DecodePrivateKey;
        let id = generate_ca_with_bits("Time CA", "Example", 10, OffsetDateTime::now_utc(), bits).unwrap();
        let key = rsa::RsaPrivateKey::from_pkcs8_der(&id.key_pkcs8_der).unwrap();
        let ct = rsa::RsaPublicKey::from(&key).encrypt(&mut OsRng, rsa::Pkcs1v15Encrypt, &[7u8; 16]).unwrap();
        let t = Instant::now();
        for _ in 0..20 {
            key.decrypt_blinded(&mut OsRng, rsa::Pkcs1v15Encrypt, &ct).unwrap();
        }
        eprintln!("RSA {bits}: private-key operation {:?} each", t.elapsed() / 20);
        eprintln!("RSA {bits}: {:?}", times);
    }
    let t = Instant::now();
    let (_, ca) = (0, generate_ca("Time CA", "Example", 10, OffsetDateTime::now_utc()).unwrap().open().unwrap());
    let _ = ca;
    eprintln!("default ({} bits) incl. open: {:?}", CA_KEY_BITS, t.elapsed());
}
