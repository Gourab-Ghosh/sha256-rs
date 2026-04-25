#[cfg(test)]
use sha256sum::*;

#[test]
fn hashes_single_block_messages() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"hello world"),
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );
}

#[test]
fn hashes_messages_larger_than_one_block() {
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    let message = "hello world".repeat(100);
    assert_eq!(
        sha256_hex(message.as_bytes()),
        "68cd07733b3b97926512d4bbe9b660bb5beff0675579833a52e6e059557d57f6"
    );
}

#[test]
fn hashes_incremental_updates() {
    let message = "hello world".repeat(10_000);
    let mut hasher = Sha256::new();

    for chunk in message.as_bytes().chunks(17) {
        hasher.update(chunk);
    }

    assert_eq!(hasher.finalize(), sha256(message.as_bytes()));
}

#[test]
fn hashes_reader_streams() {
    let message = "abc123".repeat(20_000);
    let hash = sha256_reader_hex(std::io::Cursor::new(message.as_bytes())).unwrap();

    assert_eq!(hash, sha256_hex(message.as_bytes()));
}
