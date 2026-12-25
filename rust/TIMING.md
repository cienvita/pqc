# Timing test

Looks for running time that depends on secret values, in the manner of dudect. The method,
the cases and how to read the result are described in `dotnet/test/Pqc.Timing/README.md`;
this is the same test on the Rust code. It is `src/mldsa/timing.rs`, an ignored test, so
that it can call the private functions without the library exposing them.

```
cargo test --release --lib timing -- --ignored --nocapture
```

Options are environment variables: `PQC_TIMING_N` (measurements per case),
`PQC_TIMING_THRESHOLD` (|t|, 10 by default) and `PQC_TIMING_CASES` (case name prefixes
separated by spaces). The test fails when a case does not behave as expected.

Add `--target i686-pc-windows-msvc`, or another 32-bit target that is installed, to
measure a 32-bit build.

Run it with `--release`. Without it the code is compiled with overflow checks, which
branch on the values being checked.

What the compiler does with the source decides the result, so a run covers one compiler
version, one target and one processor.

Differences from the .NET test:

* no `fixed-time-equals` case: the library compares only public values;
* no `hedged-sign-*` cases: the caller supplies rnd, so the `sign-*` cases are the hedged
  variant already;
* the process is not pinned to a core and its priority is not raised, since the standard
  library has no way to do either. Use `start /affinity 4 /high` on Windows or `taskset`
  on Linux.

The runs are not part of CI: shared runners are too noisy for a threshold to mean much.
