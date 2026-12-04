fn main() {
    std::fs::write("/out/unexpected-build-execution", "build script ran").unwrap();
}
