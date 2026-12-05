"""SHA-3 and SHAKE, FIPS 202. Written for reading, not speed."""

MASK = (1 << 64) - 1


def _rotl(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK if n else x


def _round_constants():
    # rc(t), FIPS 202 algorithm 5, as a degree 8 LFSR.
    constants = []
    r = 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            if r & 1:
                rc |= 1 << ((1 << j) - 1)
            r <<= 1
            if r & 0x100:
                r ^= 0x171
        constants.append(rc)
    return constants


def _rho_offsets():
    offsets = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        offsets[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return offsets


RC = _round_constants()
RHO = _rho_offsets()


def keccak_f1600(lanes):
    """Keccak-f[1600] on 25 lanes, lanes[x + 5 * y]. FIPS 202 section 3.3."""
    a = [[lanes[x + 5 * y] for y in range(5)] for x in range(5)]
    for rc in RC:
        # theta
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        # rho and pi
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl(a[x][y], RHO[x][y])
        # chi
        a = [
            [b[x][y] ^ (~b[(x + 1) % 5][y] & MASK & b[(x + 2) % 5][y]) for y in range(5)]
            for x in range(5)
        ]
        # iota
        a[0][0] ^= rc
    return [a[i % 5][i // 5] for i in range(25)]


class Sponge:
    """Keccak[c] sponge with incremental absorb and squeeze."""

    def __init__(self, rate, suffix):
        self.rate = rate
        self.suffix = suffix
        self.state = bytearray(200)
        self.pos = 0
        self.squeezing = False

    def _permute(self):
        lanes = [int.from_bytes(self.state[8 * i : 8 * i + 8], "little") for i in range(25)]
        self.state = bytearray(b"".join(l.to_bytes(8, "little") for l in keccak_f1600(lanes)))
        self.pos = 0

    def absorb(self, data):
        assert not self.squeezing
        for byte in data:
            self.state[self.pos] ^= byte
            self.pos += 1
            if self.pos == self.rate:
                self._permute()
        return self

    def squeeze(self, n):
        if not self.squeezing:
            self.state[self.pos] ^= self.suffix
            self.state[self.rate - 1] ^= 0x80
            self._permute()
            self.squeezing = True
        out = bytearray()
        while len(out) < n:
            if self.pos == self.rate:
                self._permute()
            take = min(self.rate - self.pos, n - len(out))
            out += self.state[self.pos : self.pos + take]
            self.pos += take
        return bytes(out)


def shake128():
    return Sponge(168, 0x1F)


def shake256():
    return Sponge(136, 0x1F)


def sha3_256(data):
    return Sponge(136, 0x06).absorb(data).squeeze(32)


def sha3_512(data):
    return Sponge(72, 0x06).absorb(data).squeeze(64)
