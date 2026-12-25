# pqc-timing

Looks for running time that depends on secret values, in the manner of dudect. The method,
the cases and how to read the result are described in `dotnet/test/Pqc.Timing/README.md`;
this is the same test on the C code.

```
cmake -S . -B build && cmake --build build --target pqc-timing
build/pqc-timing                 # everything
build/pqc-timing sign ntt        # cases by prefix
build/pqc-timing --list
```

Options: `--n <measurements per case>`, `--threshold <|t|>`. The exit code is 1 when a case
does not behave as expected.

What the compiler does with the source decides the result, so a run covers one compiler,
one set of flags and one processor. Pick the compiler with `CC` and the flags with
`CMAKE_BUILD_TYPE` or `CMAKE_C_FLAGS` when configuring. For MSVC, configure with
`-G "Visual Studio 17 2022" -A x64` or `-A Win32` and build with `--config Release`. The first line of the output names
the compiler.

Differences from the .NET test:

* no `fixed-time-equals` case: the library compares only public values;
* no `hedged-sign-*` cases: the caller supplies rnd, so the `sign-*` cases are the hedged
  variant already;
* the timer is `QueryPerformanceCounter` on Windows and `clock_gettime` elsewhere. The
  process is pinned to one core on Windows and Linux, and its priority raised on Windows.

The runs are not part of CI: shared runners are too noisy for a threshold to mean much.
