use sha2::{Digest, Sha512};

fn main() {
    let digest = Sha512::digest(b"nested");
    println!("{:?}", digest);
}
