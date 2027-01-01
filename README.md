# pqc

[![stability: experimental](https://img.shields.io/badge/stability-experimental-orange)](https://github.com/cienvita/.github/blob/main/STABILITY.md)
[![CI](https://github.com/cienvita/pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/cienvita/pqc/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue)](#licence)

> **Experimental.** This project is an experiment. Do not rely on it in
> production or for any other work that matters: it may have serious bugs
> and can change in incompatible ways at any time. See the
> [stability stages](https://github.com/cienvita/.github/blob/main/STABILITY.md).

Research into post-quantum cryptography: the same algorithms
implemented in several languages and checked against one set of tests.

This is research code. It passes NIST's sample vectors and the
Wycheproof vectors, and its three implementations agree with one
another, but no cryptographer has
reviewed or audited it. The implementations have been tested for
timing side channels, with the limits `spec/README.md` lists; the C and
Rust ones on fewer compilers and processors than the .NET one. Use it
at your own risk.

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
checked against NIST's ACVP sample vectors and rejection cases and the
Wycheproof vectors, and the .NET implementation against the ML-DSA
built into .NET.

The .NET implementation was also reviewed for FIPS 204 conformance and
timing side channels by four models, each working alone: Claude
Fable 5.2, OpenAI's GPT-Astra 6 and 6.3, and xAI's Grok 4.7. The C and
Rust implementations were reviewed the same way by Claude Fable 5.2
only. What they
found has
been fixed or is listed under "Side channels" in `spec/README.md`. A
model review is not an audit, and no person with a background in
cryptography has reviewed any of this.

## Licence

MIT, see `LICENSE`. The ML-DSA test vectors under `spec/vectors/` come
from NIST's ACVP-Server and ACVP specification, which are not subject
to US copyright, and from Wycheproof, under the Apache License 2.0
(the `wycheproof-` files); `spec/README.md` records how they were
converted.
