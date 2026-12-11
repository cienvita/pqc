using Bcl = System.Security.Cryptography;

namespace Pqc.Timing;

// Hedged signing through the public API, one key against a new key for each signature,
// by this library or by the BCL. The BCL calls the operating system's ML-DSA, so it is
// the control: a difference that shows in both is not this library's.
//
// Nothing public is held equal here, because the BCL gives no handle on it: rnd is drawn
// inside, so the number of passes through the rejection loop varies from one signature
// to the next. It varies the same way in both classes, which makes this test noisier
// than SignCase and less able to see a small difference, but not biased.
internal sealed class HedgedSignCase : Case
{
    private const int PoolSize = 256;

    private readonly MLDsaParameters _p;
    private readonly bool _bcl;
    private readonly byte[] _sk;
    private readonly byte[] _message = new byte[32];
    private readonly byte[] _signature;
    private byte[][][]? _keys;
    private Bcl.MLDsa[][]? _bclKeys;
    private Bcl.MLDsa? _bclKey;

    public HedgedSignCase(MLDsaParameters p, bool bcl)
    {
        _p = p;
        _bcl = bcl;
        _sk = new byte[p.PrivateKeyBytes];
        _signature = new byte[p.SignatureBytes];
    }

    public static bool BclSupported => Bcl.MLDsa.IsSupported;

    public override string Name => $"{(_bcl ? "bcl-" : string.Empty)}hedged-sign-{_p.Name}";

    public override int DefaultMeasurements => 30_000;

    public override void Prepare(int cls, Random random)
    {
        if (_keys is null)
        {
            BuildPools();
        }

        int index = random.Next(PoolSize);
        _keys![cls][index].CopyTo(_sk, 0);
        _bclKey = _bclKeys?[cls][index];
        random.NextBytes(_message);
    }

    public override void Run()
    {
        if (_bcl)
        {
            _bclKey!.SignData(_message.AsSpan(), _signature.AsSpan());
        }
        else
        {
            MLDsa.Sign(_p, _sk, _message, default, _signature);
        }
    }

    // Both pools hold PoolSize separate keys, so that they have the same footprint in
    // memory; in the fixed one every key comes from the same seed.
    private void BuildPools()
    {
        var random = new Random(11);
        byte[] seed = new byte[MLDsa.SeedBytes];
        byte[] fixedSeed = new byte[MLDsa.SeedBytes];
        byte[] pk = new byte[_p.PublicKeyBytes];
        random.NextBytes(fixedSeed);
        _keys = [new byte[PoolSize][], new byte[PoolSize][]];
        _bclKeys = _bcl ? [new Bcl.MLDsa[PoolSize], new Bcl.MLDsa[PoolSize]] : null;
        Bcl.MLDsaAlgorithm? algorithm = _bcl ? Algorithm() : null;
        for (int cls = 0; cls < 2; cls++)
        {
            for (int i = 0; i < PoolSize; i++)
            {
                random.NextBytes(seed);
                byte[] from = cls == 0 ? fixedSeed : seed;
                byte[] sk = new byte[_p.PrivateKeyBytes];
                MLDsa.GenerateKey(_p, from, pk, sk);
                _keys[cls][i] = sk;
                if (_bclKeys is not null)
                {
                    _bclKeys[cls][i] = Bcl.MLDsa.ImportMLDsaPrivateSeed(algorithm!, from);
                }
            }
        }
    }

    private Bcl.MLDsaAlgorithm Algorithm() => _p.Name switch
    {
        "ML-DSA-44" => Bcl.MLDsaAlgorithm.MLDsa44,
        "ML-DSA-65" => Bcl.MLDsaAlgorithm.MLDsa65,
        _ => Bcl.MLDsaAlgorithm.MLDsa87,
    };
}
