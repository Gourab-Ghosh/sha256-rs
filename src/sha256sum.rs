use super::*;

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/sha256sum.rs"));

struct Sha256;

impl Sha256 {
    #[inline]
    fn sigma0(x: u32) -> u32 {
        x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
    }

    #[inline]
    fn sigma1(x: u32) -> u32 {
        x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
    }

    #[inline]
    fn big_sigma0(x: u32) -> u32 {
        x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
    }

    #[inline]
    fn big_sigma1(x: u32) -> u32 {
        x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
    }

    #[inline]
    fn choice(x: u32, y: u32, z: u32) -> u32 {
        (x & y) ^ (!x & z)
    }

    #[inline]
    fn majority(x: u32, y: u32, z: u32) -> u32 {
        (x & y) ^ (x & z) ^ (y & z)
    }

    fn generate_bytes(input: &[u8]) -> Vec<u8> {
        let mut bytes = input.to_vec();
        let bit_len = (bytes.len() as u64) * 8;
        bytes.push(0x80); // Append '1' bit

        while (bytes.len() * 8) % 512 != 448 {
            bytes.push(0x00); // Append '0' bits
        }

        bytes.extend_from_slice(&bit_len.to_be_bytes()); // Append original message length
        bytes
    }

    fn get_schedule(message_block: &[u8; 64]) -> [u32; 64] {
        let mut schedule = [0u32; 64];
        for (i, window) in message_block.chunks_exact(4).enumerate() {
            schedule[i] = u32::from_be_bytes(window.try_into().unwrap());
        }
        for i in 16..64 {
            schedule[i] = Self::sigma1(schedule[i - 2])
                .wrapping_add(schedule[i - 7])
                .wrapping_add(Self::sigma0(schedule[i - 15]))
                .wrapping_add(schedule[i - 16]);
        }
        schedule
    }

    fn compress_block(hash_values: &mut [u32; 8], message: &[u8; 64]) {
        let schedule = Self::get_schedule(message);
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *hash_values;

        for (&schedule, &constant) in schedule.iter().zip_eq(ROUND_CONSTANTS.iter()) {
            let t1 = h
                .wrapping_add(Self::big_sigma1(e))
                .wrapping_add(Self::choice(e, f, g))
                .wrapping_add(schedule)
                .wrapping_add(constant);
            let t2 = Self::big_sigma0(a).wrapping_add(Self::majority(a, b, c));
            [h, g, f, e, d, c, b, a] = [g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2)];
        }

        hash_values
            .iter_mut()
            .zip_eq([a, b, c, d, e, f, g, h])
            .for_each(|(hash_value, value)| *hash_value = hash_value.wrapping_add(value));
    }

    fn hash_values_to_bytes(hash_values: [u32; 8]) -> [u8; 32] {
        let mut hash = [0u8; 32];
        hash.chunks_mut(4)
            .zip_eq(hash_values)
            .for_each(|(chunk, value)| chunk.copy_from_slice(&value.to_be_bytes()));
        hash
    }

    fn hash(message: &[u8]) -> [u8; 32] {
        let bytes = Self::generate_bytes(message);
        let mut hash_values = INITIAL_HASH_VALUES;

        for chunk in bytes.chunks_exact(64) {
            Self::compress_block(&mut hash_values, chunk.try_into().unwrap());
        }

        Self::hash_values_to_bytes(hash_values)
    }
}

#[inline]
pub fn sha256(message: &[u8]) -> [u8; 32] {
    Sha256::hash(message)
}

#[inline]
pub fn sha256_hex(message: &[u8]) -> String {
    sha256(message).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn test() {
    let string = "hello world".repeat(100);
    // let string = "hello world".repeat(100);
    println!("{}", sha256_hex(string.as_bytes()));
}
