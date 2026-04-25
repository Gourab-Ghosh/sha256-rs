use super::*;

include!(concat!(env!("OUT_DIR"), "/sha256sum.rs"));

pub struct Sha256 {
    hash_values: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    message_len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            hash_values: INITIAL_HASH_VALUES,
            buffer: [0; 64],
            buffer_len: 0,
            message_len: 0,
        }
    }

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

    pub fn update(&mut self, mut input: &[u8]) {
        self.message_len = self
            .message_len
            .checked_add(input.len() as u64)
            .expect("message is too long to hash with SHA-256");

        if self.buffer_len > 0 {
            let bytes_to_buffer = (64 - self.buffer_len).min(input.len());
            self.buffer[self.buffer_len..self.buffer_len + bytes_to_buffer]
                .copy_from_slice(&input[..bytes_to_buffer]);
            self.buffer_len += bytes_to_buffer;
            input = &input[bytes_to_buffer..];

            if self.buffer_len == 64 {
                Self::compress_block(&mut self.hash_values, &self.buffer);
                self.buffer_len = 0;
            }
        }

        let mut chunks = input.chunks_exact(64);
        for chunk in &mut chunks {
            Self::compress_block(&mut self.hash_values, chunk.try_into().unwrap());
        }

        let remainder = chunks.remainder();
        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self
            .message_len
            .checked_mul(8)
            .expect("message is too long to hash with SHA-256");

        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..].fill(0);
            Self::compress_block(&mut self.hash_values, &self.buffer);
            self.buffer = [0; 64];
            self.buffer_len = 0;
        }

        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress_block(&mut self.hash_values, &self.buffer);

        Self::hash_values_to_bytes(self.hash_values)
    }

    pub fn hash(message: &[u8]) -> [u8; 32] {
        let mut hasher = Self::new();
        hasher.update(message);
        hasher.finalize()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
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

pub fn sha256_reader(mut reader: impl Read) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; BUFFER_SIZE];

    loop {
        let bytes_read = reader.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    Ok(hasher.finalize())
}

pub fn sha256_reader_hex(reader: impl Read) -> io::Result<String> {
    Ok(sha256_reader(reader)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
