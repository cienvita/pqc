namespace Pqc.Tests;

// Known answers from spec/vectors (SHAKE from Python hashlib, ML-DSA from
// NIST ACVP-Server). Unlike the BCL comparisons, these run on every target framework.
public class VectorTests
{
    public static TheoryData<string> ShakeCases => Ids("shake.txt");

    public static TheoryData<string> KeyGenCases => Ids("mldsa-keygen.txt");

    public static TheoryData<string> SigGenCases => Ids("mldsa-siggen.txt");

    public static TheoryData<string> SigVerCases => Ids("mldsa-sigver.txt");

    [Theory]
    [MemberData(nameof(ShakeCases))]
    public void Shake_known_answer(string id)
    {
        var v = Find("shake.txt", id);
        byte[] expected = Hex.Decode(v["out"]);
        var h = v["alg"] switch
        {
            "SHAKE128" => Shake.Shake128(),
            "SHAKE256" => Shake.Shake256(),
            "SHA3-256" => Shake.Sha3_256(),
            "SHA3-512" => Shake.Sha3_512(),
            var alg => throw new InvalidOperationException($"unknown alg {alg}"),
        };
        h.Absorb(Hex.Decode(v["msg"]));
        byte[] actual = new byte[expected.Length];
        h.Squeeze(actual);
        Assert.Equal(v["out"], Hex.Encode(actual));
    }

    [Theory]
    [MemberData(nameof(KeyGenCases))]
    public void MLDsa_keygen_known_answer(string id)
    {
        var v = Find("mldsa-keygen.txt", id);
        MLDsaParameters p = MLDsaTests.Resolve(v["set"]);
        byte[] pk = new byte[p.PublicKeyBytes];
        byte[] sk = new byte[p.PrivateKeyBytes];
        MLDsa.GenerateKey(p, Hex.Decode(v["seed"]), pk, sk);
        Assert.Equal(v["pk"], Hex.Encode(pk));
        Assert.Equal(v["sk"], Hex.Encode(sk));
    }

    [Theory]
    [MemberData(nameof(SigGenCases))]
    public void MLDsa_siggen_known_answer(string id)
    {
        var v = Find("mldsa-siggen.txt", id);
        MLDsaParameters p = MLDsaTests.Resolve(v["set"]);
        byte[] sig = new byte[p.SignatureBytes];
        MLDsa.SignInternal(p, Hex.Decode(v["sk"]), FormatMessage(v), Hex.Decode(v["rnd"]), sig);
        Assert.Equal(v["sig"], Hex.Encode(sig));
    }

    [Theory]
    [MemberData(nameof(SigVerCases))]
    public void MLDsa_sigver_known_answer(string id)
    {
        var v = Find("mldsa-sigver.txt", id);
        MLDsaParameters p = MLDsaTests.Resolve(v["set"]);
        bool ok = MLDsa.Verify(p, Hex.Decode(v["pk"]), Hex.Decode(v["msg"]), Hex.Decode(v["ctx"]), Hex.Decode(v["sig"]));
        Assert.Equal(v["result"] == "pass", ok);
    }

    // M' = 0 || |ctx| || ctx || msg, FIPS 204 algorithm 2 (pure ML-DSA).
    private static byte[] FormatMessage(Dictionary<string, string> v)
    {
        byte[] ctx = Hex.Decode(v["ctx"]);
        byte[] msg = Hex.Decode(v["msg"]);
        byte[] m = new byte[2 + ctx.Length + msg.Length];
        m[1] = (byte)ctx.Length;
        ctx.CopyTo(m, 2);
        msg.CopyTo(m, 2 + ctx.Length);
        return m;
    }

    private static TheoryData<string> Ids(string file)
    {
        var data = new TheoryData<string>();
        foreach (var id in Load(file).Keys)
        {
            data.Add(id);
        }

        return data;
    }

    private static Dictionary<string, string> Find(string file, string id) => Load(file)[id];

    // Blocks of "key = value" lines separated by blank lines; '#' starts a comment. A block is
    // named by its set and tcId when it has them, otherwise by its position.
    private static Dictionary<string, Dictionary<string, string>> Load(string file)
    {
        var result = new Dictionary<string, Dictionary<string, string>>();
        var block = new Dictionary<string, string>();
        void Flush()
        {
            if (block.Count == 0)
            {
                return;
            }

            string id = block.TryGetValue("tcId", out var tc)
                ? $"{block["set"]}/{tc}"
                : $"{(block.TryGetValue("alg", out var alg) ? alg : "case")}#{result.Count}";
            result.Add(id, block);
            block = new Dictionary<string, string>();
        }

        string path = Path.Combine(AppContext.BaseDirectory, "vectors", file);
        foreach (string raw in File.ReadAllLines(path))
        {
            string line = raw.Trim();
            if (line.StartsWith("#", StringComparison.Ordinal))
            {
                continue;
            }

            if (line.Length == 0)
            {
                Flush();
                continue;
            }

            int eq = line.IndexOf('=');
            block[line.Substring(0, eq).Trim()] = line.Substring(eq + 1).Trim();
        }

        Flush();
        return result;
    }
}
