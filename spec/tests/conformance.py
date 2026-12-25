"""Runs the shared conformance checks against every implementation.

usage: python conformance.py [--no-build] [name ...]

With no names, every implementation is checked. Each one is driven
through its harness, a program that reads one command per line on stdin
and writes one result line on stdout; see ../README.md for the protocol.
"reference" is the Python code in ../reference, called in process.

Three kinds of check are run:

* the known answers in ../vectors
* inputs from a fixed-seed generator, where the expected answer comes
  from the Python reference
* malformed private keys, which every implementation refuses and the
  reference does not check for
"""

import argparse
import functools
import hashlib
import pathlib
import random
import subprocess
import sys

SPEC = pathlib.Path(__file__).resolve().parent.parent
ROOT = SPEC.parent
sys.path.insert(0, str(SPEC / "reference"))

import fips202  # noqa: E402
import fips204  # noqa: E402

EXE = ".exe" if sys.platform == "win32" else ""

# name -> (directory, build commands, harness command)
IMPLEMENTATIONS = {
    "dotnet": (
        "dotnet",
        [["dotnet", "build", "-c", "Release", "--nologo", "-v", "quiet", "test/Pqc.Harness"]],
        ["dotnet", "run", "--no-build", "-c", "Release", "--project", "test/Pqc.Harness"],
    ),
    "c": (
        "c",
        [["cmake", "-S", ".", "-B", "build"], ["cmake", "--build", "build", "--target", "pqc-harness"]],
        ["build/pqc-harness" + EXE],
    ),
    "rust": (
        "rust",
        [["cargo", "build", "--quiet", "--release", "--example", "harness"]],
        ["target/release/examples/harness" + EXE],
    ),
}

SHAKES = {
    "SHAKE128": lambda: fips202.Sponge(168, 0x1F),
    "SHAKE256": lambda: fips202.Sponge(136, 0x1F),
    "SHA3-256": lambda: fips202.Sponge(136, 0x06),
    "SHA3-512": lambda: fips202.Sponge(72, 0x06),
}
FIXED_OUTPUT = {"SHA3-256": 32, "SHA3-512": 64}


def to_hex(data):
    return data.hex().upper() or "-"


def from_hex(text):
    return b"" if text == "-" else bytes.fromhex(text)


class Reference:
    """The Python reference behind the harness protocol."""

    def request(self, *args):
        op, name, *rest = args
        if op == "shake":
            return to_hex(SHAKES[name]().absorb(from_hex(rest[0])).squeeze(int(rest[1])))
        p = fips204.PARAMS[name]
        data = [from_hex(x) for x in rest]
        if op == "keygen":
            if len(data[0]) != 32:
                return "error bad seed length"
            return " ".join(to_hex(x) for x in fips204.keygen(p, *data))
        if op.startswith("sign") and len(data[0]) != p.sk_bytes:
            return "error bad private key length"
        if op in ("sign-internal", "sign-mu"):
            sk, data, rnd = data
            mu = data if op == "sign-mu" else fips204.H(sk[64:128] + data, 64)
            sig, passes = fips204.sign_mu(p, sk, mu, rnd)
            return f"{to_hex(sig)} {passes}"
        if op == "sign":
            try:
                return to_hex(fips204.sign(p, *data))
            except ValueError as e:
                return f"error {e}"
        if op == "verify":
            return "true" if fips204.verify(p, *data) else "false"
        return "error unknown command"

    def close(self):
        pass


class Harness:
    """An implementation's harness process."""

    def __init__(self, directory, command):
        command = [str(directory / command[0]) if "/" in command[0] else command[0], *command[1:]]
        self.process = subprocess.Popen(
            command, cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="ascii"
        )

    def request(self, *args):
        self.process.stdin.write(" ".join(args) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError(f"harness exited with code {self.process.wait()}")
        return line.rstrip("\r\n")

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=30)


def records(name):
    record = {}
    for line in (SPEC / "vectors" / name).read_text(encoding="ascii").splitlines():
        if line.startswith("#"):
            continue
        if not line:
            if record:
                yield record
            record = {}
            continue
        key, _, value = line.partition(" =")
        record[key] = value.strip() or "-"
    if record:
        yield record


def sha256(*fields):
    return hashlib.sha256(b"".join(from_hex(x) for x in fields)).hexdigest().upper()


def key_hash(answer):
    """A keygen answer as the SHA-256 of the public key followed by the private key."""
    return answer if answer.startswith("error") else sha256(*answer.split(" "))


def sig_hash(answer):
    """A signing answer as the SHA-256 of the signature."""
    return answer if answer.startswith("error") else sha256(answer.split(" ")[0])


def sig_hash_and_passes(answer):
    """The same, followed by the number of passes through the rejection loop."""
    return answer if answer.startswith("error") else f"{sig_hash(answer)} {answer.split(' ')[1]}"


def sig_hash_rejected(answer):
    """The same, where all that is known is that the loop rejected at least once."""
    hashed, _, passes = sig_hash_and_passes(answer).partition(" ")
    return hashed if passes.isdecimal() and int(passes) > 1 else f"{hashed} {passes}"


@functools.lru_cache(maxsize=None)
def reference_private_key(name, seed):
    return to_hex(fips204.keygen(fips204.PARAMS[name], from_hex(seed))[1])


ZERO_RND = to_hex(bytes(32))


def wycheproof_sign(label, r, sk, quick=False):
    """The message of a Wycheproof signing case, and mu where the case gives it.

    With quick, mu is signed only where the case has no message: the two
    give the same signature.
    """
    rnd = r.get("rnd", ZERO_RND)
    if "msg" in r:
        request = ("sign", r["set"], sk, r["msg"], r.get("ctx", "-"), rnd)
        yield label, request, r.get("sigHash", "error"), sig_hash
    if "mu" in r and not (quick and "msg" in r):
        request = ("sign-mu", r["set"], sk, r["mu"], rnd)
        yield f"{label}, from mu", request, r.get("sigHash", "error"), sig_hash


def vector_checks(quick=False):
    """Yields (label, request, expected answer) or the same with a function
    that the answer is passed through before it is compared.

    With quick, the Wycheproof signing cases flagged ManySteps are left out,
    and so is signing from mu where the case also has the message.
    """
    for i, r in enumerate(records("shake.txt")):
        yield f"shake.txt #{i}", ("shake", r["alg"], r["msg"], str(len(r["out"]) // 2)), r["out"]
    for r in records("mldsa-keygen.txt"):
        yield f"keygen tcId {r['tcId']}", ("keygen", r["set"], r["seed"]), f"{r['pk']} {r['sk']}"
    for r in records("mldsa-siggen.txt"):
        request = ("sign", r["set"], r["sk"], r["msg"], r["ctx"], r["rnd"])
        yield f"siggen tcId {r['tcId']}", request, r["sig"]
    for r in records("mldsa-sigver.txt"):
        request = ("verify", r["set"], r["pk"], r["msg"], r["ctx"], r["sig"])
        yield f"sigver tcId {r['tcId']} ({r['reason']})", request, "true" if r["result"] == "pass" else "false"
    for r in records("wycheproof-mldsa-verify.txt"):
        request = ("verify", r["set"], r["pk"], r["msg"], r["ctx"], r["sig"])
        label = f"wycheproof verify {r['set']} tcId {r['tcId']} ({r['comment']})"
        yield label, request, "true" if r["result"] == "pass" else "false"

    # Keys come from the reference here: what is under test is signing, and each
    # implementation's key generation is compared with keyHash on its own.
    for r in records("mldsa-rejection.txt"):
        label = f"rejection tcId {r['tcId']}"
        yield f"{label} keygen", ("keygen", r["set"], r["seed"]), r["keyHash"], key_hash
        request = ("sign-internal", r["set"], reference_private_key(r["set"], r["seed"]), r["mprime"], ZERO_RND)
        if "rejections" in r:
            yield label, request, f"{r['sigHash']} {int(r['rejections']) + 1}", sig_hash_and_passes
        else:
            yield label, request, r["sigHash"], sig_hash_rejected
    for r in records("wycheproof-mldsa-sign-seed.txt"):
        label = f"wycheproof sign {r['set']} tcId {r['tcId']} ({r['comment']})"
        if len(from_hex(r["seed"])) != 32:
            yield label, ("keygen", r["set"], r["seed"]), "error"
            continue
        if "ManySteps" in r["flags"] and quick:
            continue
        yield from wycheproof_sign(label, r, reference_private_key(r["set"], r["seed"]), quick)
    for r in records("wycheproof-mldsa-sign-noseed.txt"):
        if "InvalidPrivateKey" not in r["flags"]:
            label = f"wycheproof sign {r['set']} tcId {r['tcId']} ({r['comment']})"
            yield from wycheproof_sign(label, r, r["sk"])


def malformed_key_checks():
    """Private keys with s1 or s2 out of range. FIPS 204 does not say what
    signing does with one, so these are not run against the reference."""
    for r in records("wycheproof-mldsa-sign-noseed.txt"):
        if "InvalidPrivateKey" in r["flags"]:
            label = f"wycheproof sign {r['set']} tcId {r['tcId']} ({r['comment']})"
            yield from wycheproof_sign(label, r, r["sk"])


def generated_checks():
    """Yields (label, request, expected answer), answers from the reference."""
    rng = random.Random(204)
    reference = Reference()

    for name in SHAKES:
        for _ in range(6):
            msg = to_hex(rng.randbytes(rng.randrange(0, 700)))
            out = str(FIXED_OUTPUT.get(name) or rng.randrange(1, 600))
            request = ("shake", name, msg, out)
            yield f"{name} generated", request, reference.request(*request)

    for name, p in fips204.PARAMS.items():
        for i in range(2):
            label = f"{name} generated #{i}"
            seed = to_hex(rng.randbytes(32))
            keys = reference.request("keygen", name, seed)
            yield f"{label} keygen", ("keygen", name, seed), keys
            pk, sk = keys.split()

            msg = to_hex(rng.randbytes(rng.randrange(0, 200)))
            ctx = to_hex(rng.randbytes(rng.choice([0, 1, 255])))
            rnd = to_hex(rng.randbytes(32) if i else bytes(32))
            sig = reference.request("sign", name, sk, msg, ctx, rnd)
            yield f"{label} sign", ("sign", name, sk, msg, ctx, rnd), sig
            yield f"{label} verify", ("verify", name, pk, msg, ctx, sig), "true"

            other = to_hex(from_hex(msg) + b"\x00")
            yield f"{label} verify, other message", ("verify", name, pk, other, ctx, sig), "false"
            other = to_hex(from_hex(ctx)[:-1] if ctx != "-" else b"\x00")
            yield f"{label} verify, other context", ("verify", name, pk, msg, other, sig), "false"
            yield f"{label} verify, short signature", ("verify", name, pk, msg, ctx, sig[:-2]), "false"
            yield f"{label} verify, short public key", ("verify", name, pk[:-2], msg, ctx, sig), "false"
            long_ctx = to_hex(bytes(256))
            yield f"{label} verify, 256 byte context", ("verify", name, pk, msg, long_ctx, sig), "false"
            yield f"{label} sign, 256 byte context", ("sign", name, sk, msg, long_ctx, rnd), "error"

            for offset in range(0, p.sig_bytes, p.sig_bytes // 7):
                bad = bytearray(from_hex(sig))
                bad[offset] ^= 0x01
                request = ("verify", name, pk, msg, ctx, to_hex(bad))
                yield f"{label} verify, bit flipped at byte {offset}", request, "false"


def check(name, target, checks):
    failures = 0
    for label, request, expected, *view in checks:
        actual = target.request(*request)
        if expected == "error":
            actual = actual.split(" ")[0]
        elif view:
            actual = view[0](actual)
        if actual != expected:
            failures += 1
            print(f"  FAIL {name}: {label}")
            print(f"    expected {expected[:64]}")
            print(f"    actual   {actual[:64]}")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("names", nargs="*", choices=[[], "reference", *IMPLEMENTATIONS], default=[])
    parser.add_argument("--no-build", action="store_true", help="use the harnesses as already built")
    args = parser.parse_args()
    names = args.names or ["reference", *IMPLEMENTATIONS]

    # The reference is checked against the vectors only; the generated answers are its own.
    # It is slow, so it gets the shorter list: mldsa-rejection.txt still takes it through
    # each rejection.
    vectors = list(vector_checks())
    reference_vectors = list(vector_checks(quick=True))
    generated = list(generated_checks()) + list(malformed_key_checks())

    failed = False
    for name in names:
        if name == "reference":
            target, checks = Reference(), reference_vectors
        else:
            directory, build, command = IMPLEMENTATIONS[name]
            directory = ROOT / directory
            if not args.no_build:
                for step in build:
                    subprocess.run(step, cwd=directory, check=True)
            target, checks = Harness(directory, command), vectors + generated
        try:
            failures = check(name, target, checks)
        finally:
            target.close()
        failed |= failures > 0
        print(f"{name}: {len(checks) - failures} of {len(checks)} passed")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
