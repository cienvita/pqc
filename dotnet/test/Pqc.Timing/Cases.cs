namespace Pqc.Timing;

internal static class Cases
{
    public static List<Case> All()
    {
        MLDsaParameters p44 = MLDsaParameters.MLDsa44;
        MLDsaParameters p65 = MLDsaParameters.MLDsa65;
        MLDsaParameters p87 = MLDsaParameters.MLDsa87;
        List<Case> cases =
        [
            new EarlyExitControl(),
            new SameDistributionControl(),
            new PolyCase("ntt", static (work, other, result) => MLDsa.Ntt(work)),
            new PolyCase("inverse-ntt", static (work, other, result) => MLDsa.InvNtt(work)),
            new PolyCase("pointwise-multiply", static (work, other, result) => MLDsa.PointwiseMultiply(work, other, result)),
            new ReduceCase(p44),
            new ReduceCase(p65),
            new UnpackEtaCase(p44),
            new UnpackEtaCase(p65),
            new FixedTimeEqualsCase(),
            new SignCase(p44, extreme: false),
            new SignCase(p44, extreme: true),
            new SignCase(p65, extreme: false),
            new SignCase(p65, extreme: true),
            new SignCase(p87, extreme: false),
            new SignCase(p87, extreme: true),
            new HedgedSignCase(p44, bcl: false),
            new HedgedSignCase(p65, bcl: false),
            new HedgedSignCase(p87, bcl: false),
        ];

        // The same test on the BCL's ML-DSA, where the operating system has one.
        if (HedgedSignCase.BclSupported)
        {
            cases.Add(new HedgedSignCase(p44, bcl: true));
            cases.Add(new HedgedSignCase(p65, bcl: true));
            cases.Add(new HedgedSignCase(p87, bcl: true));
        }

        return cases;
    }

    internal static int Sink;
}

// A comparison that stops at the first difference: the test must report this one.
internal sealed class EarlyExitControl : Case
{
    private readonly byte[] _a = new byte[4096];
    private readonly byte[] _b = new byte[4096];
    private readonly byte[] _other = new byte[4096];

    public override string Name => "control-early-exit";

    public override Expectation Expectation => Expectation.Variable;

    public override int DefaultMeasurements => 20_000;

    public override void Prepare(int cls, Random random)
    {
        random.NextBytes(_a);
        random.NextBytes(_other);
        int mask = -cls;
        for (int i = 0; i < _b.Length; i++)
        {
            _b[i] = (byte)(_a[i] ^ (_other[i] & mask));
        }
    }

    public override void Run()
    {
        int equal = 1;
        for (int i = 0; i < _a.Length; i++)
        {
            if (_a[i] != _b[i])
            {
                equal = 0;
                break;
            }
        }

        Cases.Sink ^= equal;
    }
}

// Both classes drawn the same way: the test must not report this one.
internal sealed class SameDistributionControl : Case
{
    private readonly int[] _work = new int[PolyCase.Batch * MLDsa.N];

    public override string Name => "control-same-distribution";

    public override void Prepare(int cls, Random random) => PolyCase.FillRandom(_work, random, 1);

    public override void Run()
    {
        for (int i = 0; i < _work.Length; i += MLDsa.N)
        {
            MLDsa.Ntt(_work.AsSpan(i, MLDsa.N));
        }
    }
}

internal delegate void PolyOperation(Span<int> work, ReadOnlySpan<int> other, Span<int> result);

// A polynomial operation on all-zero coefficients against random ones below Q in absolute
// value. Several polynomials per measurement, because one takes less than a timer tick.
internal sealed class PolyCase : Case
{
    public const int Batch = 16;

    private readonly int[] _work = new int[Batch * MLDsa.N];
    private readonly int[] _other = new int[MLDsa.N];
    private readonly int[] _result = new int[MLDsa.N];
    private readonly PolyOperation _operation;

    public PolyCase(string name, PolyOperation operation)
    {
        Name = name;
        _operation = operation;
        FillRandom(_other, new Random(5), 1);
    }

    public override string Name { get; }

    // Random coefficients for class 1 and zeros for class 0, by masking: both classes run
    // the same instructions and touch the same memory before the timed code, so the cache
    // and predictor state it starts from does not depend on the class.
    public static void FillRandom(int[] values, Random random, int cls)
    {
        int mask = -cls;
        for (int i = 0; i < values.Length; i++)
        {
            values[i] = random.Next(-(MLDsa.Q - 1), MLDsa.Q) & mask;
        }
    }

    public override void Prepare(int cls, Random random) => FillRandom(_work, random, cls);

    public override void Run()
    {
        for (int i = 0; i < _work.Length; i += MLDsa.N)
        {
            _operation(_work.AsSpan(i, MLDsa.N), _other, _result);
        }
    }
}

// Freeze, Center, Decompose and the norm check, as the rejection loop uses them.
internal sealed class ReduceCase : Case
{
    private readonly MLDsaParameters _p;
    private readonly int[] _work = new int[PolyCase.Batch * MLDsa.N];
    private readonly int[] _low = new int[MLDsa.N];

    public ReduceCase(MLDsaParameters p) => _p = p;

    public override string Name => $"reduce-decompose-norm-{_p.Name}";

    public override void Prepare(int cls, Random random)
    {
        int mask = -cls;
        for (int i = 0; i < _work.Length; i++)
        {
            _work[i] = random.Next(-(1 << 30), 1 << 30) & mask;
        }
    }

    public override void Run()
    {
        int sink = 0;
        for (int i = 0; i < _work.Length; i += MLDsa.N)
        {
            for (int n = 0; n < MLDsa.N; n++)
            {
                int a = _work[i + n];
                MLDsa.Decompose(_p, MLDsa.Freeze(a), out int high, out _low[n]);
                sink ^= high ^ MLDsa.Center(a);
            }

            sink ^= MLDsa.ExceedsNorm(_low, _p.Gamma2 - _p.Beta) ? 1 : 0;
        }

        Cases.Sink ^= sink;
    }
}

// Private key s1 and s2 decoding, with the range check, on valid encodings.
internal sealed class UnpackEtaCase : Case
{
    private readonly MLDsaParameters _p;
    private readonly byte[] _packed;
    private readonly int[] _values = new int[MLDsa.N];
    private readonly int[] _result = new int[MLDsa.N];

    public UnpackEtaCase(MLDsaParameters p)
    {
        _p = p;
        _packed = new byte[PolyCase.Batch * 32 * p.EtaBits];
    }

    public override string Name => $"unpack-eta-{_p.Name}";

    public override void Prepare(int cls, Random random)
    {
        int size = 32 * _p.EtaBits;
        for (int i = 0; i < PolyCase.Batch; i++)
        {
            for (int n = 0; n < MLDsa.N; n++)
            {
                _values[n] = random.Next((2 * _p.Eta) + 1) & -cls;
            }

            MLDsa.PackBits(_values, _p.EtaBits, _packed.AsSpan(i * size, size));
        }
    }

    public override void Run()
    {
        int size = 32 * _p.EtaBits;
        for (int i = 0; i < PolyCase.Batch; i++)
        {
            MLDsa.UnpackEta(_p, _packed.AsSpan(i * size, size), _result);
        }
    }
}

// On .NET Framework this is the library's own stand-in; elsewhere the framework's.
internal sealed class FixedTimeEqualsCase : Case
{
    private readonly byte[] _a = new byte[64];
    private readonly byte[] _b = new byte[64];
    private readonly byte[] _other = new byte[64];

    public override string Name => "fixed-time-equals";

    public override void Prepare(int cls, Random random)
    {
        random.NextBytes(_a);
        random.NextBytes(_other);
        int mask = -cls;
        for (int i = 0; i < _b.Length; i++)
        {
            _b[i] = (byte)(_a[i] ^ (_other[i] & mask));
        }
    }

    public override void Run()
    {
        int sink = 0;
        for (int i = 0; i < 256; i++)
        {
#if NET8_0_OR_GREATER
            sink ^= System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(_a, _b) ? 1 : 0;
#else
            sink ^= CryptographicOperations.FixedTimeEquals(_a, _b) ? 1 : 0;
#endif
        }

        Cases.Sink ^= sink;
    }
}

// Whole signatures. The fixed class signs with one private key, the random class with a
// new one each time; messages and rnd are random in both.
//
// Signing time legitimately depends on public values, and those are held equal between
// the classes so that only the secret parts differ:
// * every key has the same rho, so ExpandA does the same work;
// * only inputs that sign in one pass of the rejection loop are used, because the number
//   of passes is public by design and would otherwise dominate;
// * every signature has the same number of hints. The count is in the signature, and
//   the time to write the hints follows it. The fixed keys shift its distribution by a
//   few hints, which is enough to show at large sample sizes.
// The secret parts (K, s1, s2, t0) of a random key are uniform over their valid
// encodings; signing does not need them to be consistent with a public key. The fixed key
// is either one such draw or, for the extreme variant, the all-zero encoding: every s1
// and s2 coefficient equal to eta, every t0 coefficient equal to 2^12.
internal sealed class SignCase : Case
{
    private const int PoolSize = 256;
    private const int SecretOffset = 32 + 32 + 64;

    private readonly MLDsaParameters _p;
    private readonly bool _extreme;
    private readonly byte[] _sk;
    private readonly byte[] _message = new byte[34];
    private readonly byte[] _rnd = new byte[32];
    private readonly byte[] _signature;
    private readonly int[] _values = new int[MLDsa.N];
    private (byte[] Sk, byte[] Message, byte[] Rnd)[][]? _pools;

    public SignCase(MLDsaParameters p, bool extreme)
    {
        _p = p;
        _extreme = extreme;
        _sk = new byte[p.PrivateKeyBytes];
        _signature = new byte[p.SignatureBytes];
    }

    public override string Name => $"sign-{_p.Name}-{(_extreme ? "extreme-key" : "fixed-key")}";

    public override int DefaultMeasurements => 30_000;

    public override void Prepare(int cls, Random random)
    {
        if (_pools is null)
        {
            int hints = TypicalHintCount();
            _pools = [BuildPool(fixedKey: true, hints), BuildPool(fixedKey: false, hints)];
        }

        var entry = _pools[cls][random.Next(PoolSize)];
        entry.Sk.CopyTo(_sk, 0);
        entry.Message.CopyTo(_message, 0);
        entry.Rnd.CopyTo(_rnd, 0);
    }

    public override void Run() => MLDsa.SignInternal(_p, _sk, _message, _rnd, _signature);

    // The median hint count over one-pass signatures with random keys.
    private int TypicalHintCount()
    {
        var random = new Random(9);
        int[] counts = new int[65];
        byte[] signature = new byte[_p.SignatureBytes];
        byte[] message = new byte[34];
        byte[] rnd = new byte[32];
        for (int filled = 0; filled < counts.Length;)
        {
            random.NextBytes(message);
            random.NextBytes(rnd);
            message[0] = 0;
            message[1] = 0;
            if (MLDsa.SignInternal(_p, RandomKey(random), message, rnd, signature) == 1)
            {
                counts[filled++] = HintCount(signature);
            }
        }

        Array.Sort(counts);
        return counts[counts.Length / 2];
    }

    // The last byte of the hint encoding is the running total after the last polynomial.
    private static int HintCount(byte[] signature) => signature[signature.Length - 1];

    private (byte[] Sk, byte[] Message, byte[] Rnd)[] BuildPool(bool fixedKey, int hints)
    {
        var random = new Random(fixedKey ? 7 : 8);
        var pool = new (byte[], byte[], byte[])[PoolSize];
        byte[] fixedSk = _extreme ? PublicPart() : RandomKey(random);
        byte[] signature = new byte[_p.SignatureBytes];
        for (int filled = 0; filled < PoolSize;)
        {
            // A copy per entry, so that both pools have the same footprint in memory.
            byte[] sk = fixedKey ? (byte[])fixedSk.Clone() : RandomKey(random);
            byte[] message = new byte[34];
            byte[] rnd = new byte[32];
            random.NextBytes(message);
            random.NextBytes(rnd);

            // M' for an empty context: a zero byte and a zero length, then the message.
            message[0] = 0;
            message[1] = 0;
            if (MLDsa.SignInternal(_p, sk, message, rnd, signature) == 1 && HintCount(signature) == hints)
            {
                pool[filled++] = (sk, message, rnd);
            }
        }

        return pool;
    }

    // rho, the same for every key, and zeros elsewhere.
    private byte[] PublicPart()
    {
        byte[] sk = new byte[_p.PrivateKeyBytes];
        for (int i = 0; i < 32; i++)
        {
            sk[i] = (byte)i;
        }

        return sk;
    }

    private byte[] RandomKey(Random random)
    {
        byte[] sk = PublicPart();
        byte[] head = new byte[SecretOffset - 32];
        random.NextBytes(head);
        head.CopyTo(sk, 32);

        int offset = SecretOffset;
        int size = 32 * _p.EtaBits;
        for (int i = 0; i < _p.L + _p.K; i++)
        {
            for (int n = 0; n < MLDsa.N; n++)
            {
                _values[n] = random.Next((2 * _p.Eta) + 1);
            }

            MLDsa.PackBits(_values, _p.EtaBits, sk.AsSpan(offset, size));
            offset += size;
        }

        // Every 13-bit pattern is a valid t0 coefficient.
        byte[] t0 = new byte[sk.Length - offset];
        random.NextBytes(t0);
        t0.CopyTo(sk, offset);
        return sk;
    }
}
