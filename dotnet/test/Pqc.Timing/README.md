# Pqc.Timing

Looks for running time that depends on secret values, in the manner of dudect (Reparaz,
Balasch and Verbauwhede, "Dude, is my code constant time?", 2017). Each case times one
operation on inputs of two classes, fixed and random, in random order, and compares the
two sets of timings with Welch's t-test, on all measurements and again with the slowest
ones dropped at several percentiles. A case is reported when the largest |t| reaches the
threshold, 10 by default as in dudect.

A pass means no dependence was seen at this sample size on this machine. It is not a
proof, and it says nothing about power or electromagnetic leakage.

```
dotnet run -c Release -f net10.0 --project test/Pqc.Timing             # everything
dotnet run -c Release -f net8.0 --project test/Pqc.Timing -- sign ntt  # cases by prefix
dotnet run -c Release -f net481 --project test/Pqc.Timing              # .NET Framework, scalar code
dotnet run -c Release -f net10.0 --project test/Pqc.Timing -- --list
```

Options: `--n <measurements per case>`, `--threshold <|t|>`. The exit code is 1 when a
case does not behave as expected. .NET Framework runs as a 64-bit process; add
`-p:PlatformTarget=x86` to the build for the 32-bit JIT. On .NET 8 and later, set
`DOTNET_EnableAVX2=0` to time the scalar code, and `DOTNET_TieredPGO=0` or
`DOTNET_TieredCompilation=0` to change what the JIT does with the same source.

## Cases

| Case | Fixed class | Random class |
| --- | --- | --- |
| `control-early-exit` | equal buffers | buffers that differ; a comparison that stops at the first difference, which the test must report |
| `control-same-distribution` | random | random; the test must not report this |
| `ntt`, `inverse-ntt`, `pointwise-multiply` | zero coefficients | coefficients below q in absolute value |
| `reduce-decompose-norm-*` | zeros | `Freeze`, `Center`, `Decompose` and `ExceedsNorm` over random 31-bit values |
| `unpack-eta-*` | the all-zero encoding | random valid s1 and s2 encodings |
| `fixed-time-equals` | equal buffers | different buffers; on .NET Framework this is the library's own stand-in |
| `sign-*-fixed-key` | one private key | a new private key for each signature |
| `sign-*-extreme-key` | every s1 and s2 coefficient eta, every t0 coefficient 2^12 | a new private key for each signature |
| `hedged-sign-*` | one private key | a new private key for each signature; hedged signing through the public API |
| `bcl-hedged-sign-*` | the same, signed by the BCL's ML-DSA | the same; a control, present where the operating system has ML-DSA |

The signing cases hold the public influences on signing time equal between the classes:
every key has the same rho, only inputs that sign in one pass of the rejection loop are
used, and every signature has the same number of hints. Messages and rnd are random in
both classes. What is left to differ is K, s1, s2 and t0.

The hint count is held equal because it is public (it is in the signature) and signing
time follows it. Without that, `sign-ML-DSA-44-extreme-key` on .NET 8 reached |t| of 9
at 120000 measurements, on x64 and on ARM64, with a mean of 61 hints in one class and 63
in the other; with it, 1.5.

The hedged cases hold nothing public equal, because the BCL gives no handle on rnd: the
number of passes through the rejection loop varies from one signature to the next, the
same way in both classes. That makes them noisier than the `sign-*` cases and less able
to see a small difference. They are there so that this library and the BCL are measured
the same way.

Not covered: key generation and the number of passes through the rejection loop, both of
which vary with their input by design (rejection sampling), and verification, which
handles only public values.

## Reading the result

The timer is `Stopwatch`, 100 ns on Windows, so the primitive cases run a batch per
measurement. Sensitivity at the default sample sizes is a few hundredths of a percent of
the running time.

Both classes are prepared by the same instructions touching the same memory (the fixed
class is the random one under a mask), because at this sensitivity a difference in what
is in the cache when the timed code starts shows up as a difference between the classes.
Keep that property when adding a case, and check a new case against
`control-same-distribution` over a few runs.

The runs are not part of CI: shared runners are too noisy for a threshold to mean much.
