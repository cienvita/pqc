using System.Diagnostics;
using Pqc;
using Bcl = System.Security.Cryptography;

// Rough timings against the platform implementation. Run with: dotnet run -c Release
(MLDsaParameters Ours, Bcl.MLDsaAlgorithm Theirs)[] sets =
[
    (MLDsaParameters.MLDsa44, Bcl.MLDsaAlgorithm.MLDsa44),
    (MLDsaParameters.MLDsa65, Bcl.MLDsaAlgorithm.MLDsa65),
    (MLDsaParameters.MLDsa87, Bcl.MLDsaAlgorithm.MLDsa87),
];

byte[] seed = new byte[32];
byte[] message = new byte[64];
new Random(1).NextBytes(seed);

Console.WriteLine($"{"operation",-28}{"ours us",12}{"bcl us",12}{"ratio",8}");
foreach ((MLDsaParameters p, Bcl.MLDsaAlgorithm alg) in sets)
{
    byte[] pk = new byte[p.PublicKeyBytes];
    byte[] sk = new byte[p.PrivateKeyBytes];
    byte[] sig = new byte[p.SignatureBytes];
    MLDsa.GenerateKey(p, seed, pk, sk);
    MLDsa.Sign(p, sk, message, default, sig);

    double keygen = Measure(() => MLDsa.GenerateKey(p, seed, pk, sk));
    double sign = Measure(() => MLDsa.Sign(p, sk, message, default, sig));
    double verify = Measure(() =>
    {
        if (!MLDsa.Verify(p, pk, message, default, sig))
        {
            throw new InvalidOperationException("verify failed");
        }
    });

    double bclKeygen = double.NaN, bclSign = double.NaN, bclVerify = double.NaN;
    if (Bcl.MLDsa.IsSupported)
    {
        using Bcl.MLDsa key = Bcl.MLDsa.ImportMLDsaPrivateSeed(alg, seed);
        bclKeygen = Measure(() => Bcl.MLDsa.ImportMLDsaPrivateSeed(alg, seed).Dispose());
        byte[] bclSig = key.SignData(message);
        bclSign = Measure(() => key.SignData(message.AsSpan(), bclSig.AsSpan()));
        bclVerify = Measure(() => key.VerifyData(message.AsSpan(), bclSig.AsSpan()));
    }

    Report($"{p.Name} keygen", keygen, bclKeygen);
    Report($"{p.Name} sign", sign, bclSign);
    Report($"{p.Name} verify", verify, bclVerify);
}

byte[] data = new byte[4096];
byte[] digest = new byte[32];
double shake = Measure(() =>
{
    var s = Shake.Shake256();
    s.Absorb(data);
    s.Squeeze(digest);
});
double bclShake = Bcl.Shake256.IsSupported ? Measure(() => Bcl.Shake256.HashData(data, digest)) : double.NaN;
Report("SHAKE256 4 KiB", shake, bclShake);

static void Report(string name, double ours, double theirs) =>
    Console.WriteLine($"{name,-28}{ours,12:F1}{theirs,12:F1}{ours / theirs,8:F2}");

// Median of several batches, in microseconds per call.
static double Measure(Action action)
{
    for (int i = 0; i < 200; i++)
    {
        action();
    }

    const int Batches = 15;
    const int PerBatch = 200;
    double[] results = new double[Batches];
    for (int b = 0; b < Batches; b++)
    {
        long start = Stopwatch.GetTimestamp();
        for (int i = 0; i < PerBatch; i++)
        {
            action();
        }

        results[b] = Stopwatch.GetElapsedTime(start).TotalMicroseconds / PerBatch;
    }

    Array.Sort(results);
    return results[Batches / 2];
}
