# spec

Material shared by every implementation in this repository. Nothing in
here is specific to one implementation language.

| Path | Contents |
| --- | --- |
| `REFERENCES.md` | The standards and government guidance this work follows |
| `reference/` | Python implementations written from the standards, for reading and as a test oracle |
| `vectors/` | Known answers |
| `tests/conformance.py` | Runs the vectors and reference comparisons against every implementation |

## Algorithms

| Algorithm | Standard | Parameter sets |
| --- | --- | --- |
| SHA-3, SHAKE | FIPS 202 | SHA3-256, SHA3-512, SHAKE128, SHAKE256 |
| ML-DSA | FIPS 204 | ML-DSA-44, ML-DSA-65, ML-DSA-87 |

The standards are the normative text. Files here record only what an
implementation needs beyond them: which options this project takes,
and the data used to check conformance.

## ML-DSA

Sizes in bytes, FIPS 204 table 2.

| Parameter set | Public key | Private key | Signature |
| --- | --- | --- | --- |
| ML-DSA-44 | 1312 | 2560 | 2420 |
| ML-DSA-65 | 1952 | 4032 | 3309 |
| ML-DSA-87 | 2592 | 4896 | 4627 |

Every implementation provides:

* key generation from a 32 byte seed (ML-DSA.KeyGen_internal)
* signing of a message with a context string of 0 to 255 bytes
  (ML-DSA.Sign), hedged or deterministic
* verification (ML-DSA.Verify), which returns false for a key,
  signature or context of the wrong length and does not raise

Where the 32 bytes of signing randomness (rnd) come from differs. The
.NET library draws them from the platform generator unless asked for
the deterministic variant. The C and Rust libraries have no
dependencies, so the caller passes rnd in, all zero for deterministic.

A private key whose s1 or s2 coefficients are out of range is rejected
by signing in every implementation. FIPS 204 does not require this
check; the Python reference does not make it.

Pre-hash ML-DSA (HashML-DSA) and the external-mu interface are not
covered.

## Implementations

Each implementation has its own top-level directory with its own build
and tests.

| Directory | Implementation | Harness |
| --- | --- | --- |
| `dotnet/` | C#, .NET Standard 2.0, .NET 8 and .NET 10 | `test/Pqc.Harness` |
| `c/` | C11, CMake, no dependencies | `harness/harness.c` |
| `rust/` | Rust 2024, no dependencies, no unsafe | `examples/harness.rs` |

The .NET 8 and .NET 10 builds use AVX2 where the processor has it. The
.NET Standard 2.0 build, which is what .NET Framework loads, has no AVX2
path and runs the scalar code. The .NET tests run on .NET Framework
4.8.1, .NET 8 and .NET 10.

.NET 10 has ML-DSA built in, and the `Microsoft.Bcl.Cryptography`
package brings the same types to .NET 8 and .NET Framework. Both call
the operating system and work only where it provides ML-DSA: Windows
with post-quantum support in CNG, or Linux with OpenSSL 3.5 or later.
This implementation is managed code and runs wherever .NET does. The
tests check it against the built-in where that is available.

## Side channels

Each implementation has been tested for running time that depends on
secret values, by measuring it in the manner of dudect and by reading
the machine code of the arithmetic for branches and divisions on
secrets. No dependence on the private key was found in signing. A pass
means none was seen at the sample size used, on those machines. It is
not a proof.

| Implementation | Timing test | Measured on |
| --- | --- | --- |
| .NET | `dotnet/test/Pqc.Timing` | .NET Framework 4.8.1 as a 32-bit and a 64-bit process, .NET 8 and .NET 10, on x64; .NET 8 and .NET 10 on ARM64 |
| C | `c/timing` | gcc 15.1 and clang 22 at `-O3`, and MSVC 19.44 at `/O2` as a 64-bit and as a 32-bit process, on x64 |
| Rust | `rust/TIMING.md` | rustc 1.99.1, release profile, as a 64-bit and as a 32-bit process, on x64 |

The .NET machine code was read on each of those runtimes. The C and
Rust reading was narrower. The C object code from gcc and clang at
`-O1`, `-O2`, `-O3` and `-Os`, and clang at `-Oz`, was searched for
division instructions, and the jumps in each arithmetic function were
looked at in an `-O2` build without inlining. The Rust output at
opt-level 3, `s` and `z` was searched for divisions, and the norm check
and the NTT were read at opt-level 3. All on x64.

For other targets the C and Rust code was compiled and its assembly
searched, without being run: the C code for 32-bit x86 (gcc and
clang), ARM64, ARMv7-A and ARMv7-M (clang), and the Rust code for
32-bit x86. None has a division on a secret or a library call for a
64-bit multiplication, and on 32-bit x86 the Montgomery reduction is
two multiply instructions and no jump. clang at `-Oz` calls a library
routine for the 64-bit shifts in the bit packing, on 32-bit targets;
the shift count there is a position, not a secret.

The MSVC assembly was searched in the same way, for 64-bit and 32-bit
x86 at `/O2`, `/O1` and `/Od`. There is no division on a secret. The
optimised 32-bit builds call a library routine only for the 64-bit
shifts in the bit packing. The unoptimised 32-bit build (`/Od`, the
Debug configuration) calls `__allmul` for the 64-bit products in the
Montgomery reduction, and that routine takes a shorter path when the
upper halves of its operands are zero: do not use an unoptimised
32-bit MSVC build with real keys. MSVC gets no barrier in Decompose,
and the timing test did not report a jump there.

Not done: any measurement of the gcc or clang C code as a 32-bit
build, and any measurement of either implementation on ARM. On an ARM core
whose multiplier finishes early for small operands, such as the
Cortex-M3, the 64-bit products take a time that depends on their
operands, and nothing here avoids that.

Whether the C and Rust code runs in constant time depends on the
compiler as well as on the source. Two cases were found and changed:

* `% 5` in the sampling of s1 and s2 became a division under `gcc -Os`,
  `clang -Oz` and rustc at opt-level `z`. It is now a multiplication
  and a shift.
* a mask in Decompose became a conditional jump under clang, at `-O1`
  in signing and at `-O3` in the timing test, and under rustc at
  opt-level 3. The value is now hidden from the optimiser, by an empty
  inline assembly statement in C (gcc and clang only) and by
  `black_box` in Rust, which the Rust documentation says is not a
  guarantee. The jump was on the high bits that Decompose returns.
  In signing those can be worked out from the signature for the pass
  that is accepted, and not for the passes that are rejected.

The other masks of the same form (in Freeze, Center, the norm check and
the decoding of s1 and s2) are not hidden. The timing test did not
report them in the builds measured; another compiler or version may
differ.

Running time does depend on these, by design:

* the number of passes through the rejection loop in signing, and which
  of its checks ended a pass. FIPS 204 treats the count as public;
* the number of hints, which is in the signature;
* the sampling of s1 and s2 in key generation and of the challenge in
  signing, both by rejection.

Secrets are cleared from the buffers the code owns when key generation
and signing return or throw. Values the runtime holds are out of reach:
local variables of the Keccak permutation, scalar temporaries, and in
.NET the copies the garbage collector leaves when it moves an array.
Rust has no way to clear memory that the optimiser must keep without
unsafe code, so its clearing also rests on `black_box`.

On the ARM64 machine tested, in .NET, a polynomial of all zeros takes a
few nanoseconds less to transform than a random one. A reference C
implementation measured the same way on the same machine shows the same
difference, so it comes from the processor and not from this code.

Not examined: power and electromagnetic analysis, and fault injection.

## Conformance tests

```
python spec/tests/conformance.py            # build and check everything
python spec/tests/conformance.py c rust     # only these
python spec/tests/conformance.py --no-build reference
```

Needs Python 3.9 or later and no packages. The C build is configured
with a plain `cmake -S . -B build`, so pick a compiler or generator with
the usual `CC` and `CMAKE_GENERATOR` environment variables.

The script checks each implementation against `vectors/`, then against
the Python reference on generated inputs: keys, hedged and
deterministic signatures, and verification of altered messages,
contexts, signatures and lengths. The reference itself is checked
against `vectors/` only. To keep its run to a few minutes it is not
given the Wycheproof signing cases flagged `ManySteps`, which go round
the rejection loop many times, and it signs from mu only where a case
has no message. `mldsa-rejection.txt` takes it through each rejection.

### Harness protocol

A new implementation is added to the tests by giving it a harness and
listing it in `IMPLEMENTATIONS` in `conformance.py`.

A harness reads commands from stdin, one per line, and answers each
with one line on stdout, flushed. Fields are separated by one space.
Byte strings are hex, with `-` for the empty string.

| Command | Answer |
| --- | --- |
| `shake <alg> <msg> <output bytes, decimal>` | `<output>` |
| `keygen <set> <seed>` | `<pk> <sk>` |
| `sign <set> <sk> <msg> <ctx> <rnd>` | `<sig>` |
| `sign-internal <set> <sk> <M'> <rnd>` | `<sig> <passes, decimal>` |
| `sign-mu <set> <sk> <mu> <rnd>` | `<sig> <passes, decimal>` |
| `verify <set> <pk> <msg> <ctx> <sig>` | `true` or `false` |

`<alg>` is `SHAKE128`, `SHAKE256`, `SHA3-256` or `SHA3-512`; `<set>` is
a parameter set name as in the table above. `sign-internal` is
ML-DSA.Sign_internal on a formatted message M', and `sign-mu` the same
from the 64 byte message representative mu; `<passes>` is the number of
passes through the rejection loop, one more than the number of
rejections. A command that cannot be carried out is answered with
`error` followed by free text.

## Vectors

Text files of records separated by blank lines. A record is `key =
value` lines, values in hex, and lines starting with `#` are comments.

| File | Record |
| --- | --- |
| `shake.txt` | `alg`, `msg`, `out` |
| `mldsa-keygen.txt` | `set`, `tcId`, `seed`, `pk`, `sk` |
| `mldsa-siggen.txt` | `set`, `tcId`, `sk`, `msg`, `ctx`, `rnd`, `sig` |
| `mldsa-sigver.txt` | `set`, `tcId`, `reason`, `pk`, `msg`, `ctx`, `sig`, `result` (`pass` or `fail`) |
| `mldsa-rejection.txt` | `set`, `tcId`, `rejections`, `seed`, `keyHash`, `mprime`, `sigHash` |
| `wycheproof-mldsa-verify.txt` | `set`, `tcId`, `comment`, `flags`, `pk`, `msg`, `ctx`, `sig`, `result` |
| `wycheproof-mldsa-sign-seed.txt` | `set`, `tcId`, `comment`, `flags`, `seed`, `msg`, `ctx`, `mu`, `rnd`, `sigHash`, `result` |
| `wycheproof-mldsa-sign-noseed.txt` | `set`, `tcId`, `comment`, `flags`, `sk`, `msg`, `ctx`, `mu`, `result` |

The ML-DSA files are a selection from the `gen-val/json-files` of
[NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server), converted
to this format by `vectors/generate.py`; `tcId` is the test case number
in the source file. Only the external, pure (not pre-hash) groups are
taken. ACVP-Server describes those files as samples produced by its
integration tests. They are used here as an independent check, not as a
certification. `shake.txt` is generated with Python's `hashlib`.

`mldsa-rejection.txt` is tables 1 and 2 of NIST's
[ACVP ML-DSA specification](https://pages.nist.gov/ACVP/draft-celi-acvp-ml-dsa.html):
inputs to ML-DSA.Sign_internal, deterministic, that take the rejection
loop through each of its four checks, and inputs that take it round
many times. Random inputs do not reach all four; one of them fails
about once in 10^8 signatures. `keyHash` is SHA-256 of the public key
followed by the private key, `sigHash` SHA-256 of the signature, and
`rejections`, where given, the number of rejected attempts.

The `wycheproof-` files are converted from
[Wycheproof](https://github.com/C2SP/wycheproof) (`testvectors_v1`, at
commit c0cfeee06548): malformed and boundary-case signatures, keys and
contexts. A case with `mu` and no `msg` signs mu directly. Signatures
that signing must produce are given as `sigHash`. Left out are the
valid signatures in the verify files with nothing particular about
them, and the valid cases of the sign-from-private-key files, which
repeat the sign-from-seed ones.

`conformance.py` runs every file against every implementation, and the
.NET tests run them again in process. The malformed private keys are
not run against the Python reference: FIPS 204 does not say what
signing does with one, and the reference does not check for them.
