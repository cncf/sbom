use sha2::{Digest, Sha256};
use aes_gcm::{Aes256Gcm, KeyInit};

fn main() {
    let digest = Sha256::digest(b"example");
    let cipher = Aes256Gcm::new_from_slice(&[0u8; 32]).unwrap();
    println!("{:?}", digest);
}
