# pqc

[![CI](https://github.com/cienvita/pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/cienvita/pqc/actions/workflows/ci.yml)

Research into post-quantum cryptography: the same algorithms
implemented in several languages and checked against one set of tests.

This is research code. It has not been reviewed or audited, and none of
it has been examined for side channels. Do not use it to protect
anything.

## Post-quantum cryptography

The public-key cryptography in general use (RSA, Diffie-Hellman,
elliptic curves) depends on integer factoring and discrete logarithms
being hard. Shor's algorithm solves both on a large enough quantum
computer. No such computer is known to exist, but data recorded today
can be decrypted once one does, and signatures made with these schemes
could then be forged.

Post-quantum cryptography (PQC) is public-key cryptography that runs on
ordinary computers and rests on problems for which no efficient quantum
algorithm is known, such as problems on lattices or the security of
hash functions. It is not quantum cryptography, which needs quantum
hardware.

NIST published its first PQC standards in August 2024: ML-KEM (FIPS
203) for key establishment, and ML-DSA (FIPS 204) and SLH-DSA (FIPS
205) for signatures. US and UK government guidance sets 2035 as the
date for finishing migration. `spec/REFERENCES.md` lists the standards
and guidance.

Symmetric ciphers and hash functions are affected much less. Grover's
algorithm gives at most a quadratic speedup against them, which larger
keys and outputs cover. AES-256 is considered safe against quantum
attack and is what NSA's CNSA 2.0 suite requires. NIST and NCSC also
regard AES with 128-bit keys as adequate, since Grover's algorithm
parallelizes poorly.

## Contents

| Path | Contents |
| --- | --- |
| `spec/` | References, Python reference implementations, test vectors, conformance tests |
| `dotnet/` | C#, .NET Standard 2.0, .NET 8 and .NET 10 |
| `c/` | C11 |
| `rust/` | Rust |

Implemented so far: SHA-3 and SHAKE (FIPS 202), and ML-DSA-44, -65 and
-87 (FIPS 204). `spec/README.md` describes what each implementation
provides and how to run the conformance tests.

## Use of AI

The code and documents in this repository were written with
Anthropic's Claude Fable 5.2, directed by a person. The output is
checked against NIST's ACVP sample vectors, and that is the extent of
its verification.

## Licence

MIT, see `LICENSE`. The ML-DSA test vectors under `spec/vectors/` come
from NIST's ACVP-Server and are not subject to US copyright;
`spec/README.md` records how they were converted.
