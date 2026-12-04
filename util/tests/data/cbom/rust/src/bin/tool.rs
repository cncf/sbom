use sha2::{Digest, Sha256, Sha384};

fn main() {
    let digest = Sha384::digest(b"binary");
    let supported = Sha256::digest(b"binary");
    println!("{:?}", digest);
}
