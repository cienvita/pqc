//! Keccak sponge for SHAKE128, SHAKE256 and the SHA-3 fixed-length hashes (FIPS 202).

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

// Rotation offsets and lane order for the combined rho and pi step.
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Keccak-f[1600], FIPS 202 section 3.3.
fn keccak_permute(a: &mut [u64; 25]) {
    for rc in ROUND_CONSTANTS {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                a[y + x] ^= d;
            }
        }

        let mut t = a[1];
        for i in 0..24 {
            let next = a[PI[i]];
            a[PI[i]] = t.rotate_left(RHO[i]);
            t = next;
        }

        for y in (0..25).step_by(5) {
            c.copy_from_slice(&a[y..y + 5]);
            for x in 0..5 {
                a[y + x] = c[x] ^ (!c[(x + 1) % 5] & c[(x + 2) % 5]);
            }
        }

        a[0] ^= rc;
    }
}

/// An incremental sponge. Absorb, then squeeze; absorbing after the first
/// squeeze panics.
#[derive(Clone)]
pub struct Shake {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    suffix: u8,
    squeezing: bool,
}

impl Shake {
    fn new(rate: usize, suffix: u8) -> Self {
        Shake {
            state: [0; 25],
            rate,
            pos: 0,
            suffix,
            squeezing: false,
        }
    }

    pub fn shake128() -> Self {
        Self::new(168, 0x1F)
    }

    pub fn shake256() -> Self {
        Self::new(136, 0x1F)
    }

    pub fn sha3_256() -> Self {
        Self::new(136, 0x06)
    }

    pub fn sha3_512() -> Self {
        Self::new(72, 0x06)
    }

    // Lanes are little-endian byte strings; indexing by shift keeps this portable.
    fn xor_byte(&mut self, pos: usize, byte: u8) {
        self.state[pos / 8] ^= u64::from(byte) << (8 * (pos % 8));
    }

    pub fn absorb(&mut self, data: &[u8]) {
        assert!(!self.squeezing, "cannot absorb after squeezing has started");
        for &byte in data {
            self.xor_byte(self.pos, byte);
            self.pos += 1;
            if self.pos == self.rate {
                keccak_permute(&mut self.state);
                self.pos = 0;
            }
        }
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.xor_byte(self.pos, self.suffix);
            self.xor_byte(self.rate - 1, 0x80);
            keccak_permute(&mut self.state);
            self.pos = 0;
            self.squeezing = true;
        }

        for byte in out {
            if self.pos == self.rate {
                keccak_permute(&mut self.state);
                self.pos = 0;
            }
            *byte = (self.state[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
            self.pos += 1;
        }
    }

    pub(crate) fn wipe(&mut self) {
        self.state.fill(0);
        core::hint::black_box(&mut self.state);
    }
}
