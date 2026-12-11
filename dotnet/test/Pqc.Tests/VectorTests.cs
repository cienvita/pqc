namespace Pqc.Tests;

// Known answers from spec/vectors (SHAKE from Python hashlib, ML-DSA from NIST ACVP-Server,
// the ACVP specification and Wycheproof). Unlike the BCL comparisons, these run on every
// system.
public class VectorTests
{
    public static TheoryData<string> ShakeCases => Ids("shake.txt");

    public static TheoryData<string> KeyGenCases => Ids("mldsa-keygen.txt");

    public static TheoryData<string> SigGenCases => Ids("mldsa-siggen.txt");

    public static TheoryData<string> SigVerCases => Ids("mldsa-sigver.txt");

    public static TheoryData<string> RejectionCases => Ids("mldsa-rejection.txt");

    public static TheoryData<string> WycheproofVerifyCases => Ids("wycheproof-mldsa-verify.txt");

    public static TheoryData<string> WycheproofSignSeedCases => Ids("wycheproof-mldsa-sign-seed.txt");

    public static TheoryData<string> WycheproofSignNoSeedCases => Ids("wycheproof-mldsa-sign-noseed.txt");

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

    // Signing that goes through each rejection in the loop of algorithm 7 once, or through
    // the loop many times. Random inputs reach some of these about once in 10^8 signatures.
    [Theory]
    [MemberData(nameof(RejectionCases))]
    public void MLDsa_rejection_known_answer(string id)
    {
        var v = Find("mldsa-rejection.txt", id);
        MLDsaParameters p = MLDsaTests.Resolve(v["set"]);
        byte[] pk = new byte[p.PublicKeyBytes];
        byte[] sk = new byte[p.PrivateKeyBytes];
        MLDsa.GenerateKey(p, Hex.Decode(v["seed"]), pk, sk);
        Assert.Equal(v["keyHash"], Sha256(pk, sk));

        byte[] sig = new byte[p.SignatureBytes];
        int attempts = MLDsa.SignInternal(p, sk, Hex.Decode(v["mprime"]), new byte[32], sig);
        Assert.Equal(v["sigHash"], Sha256(sig));
        if (v.TryGetValue("rejections", out string? rejections))
        {
            Assert.Equal(int.Parse(rejections), attempts - 1);
        }
        else
        {
            Assert.True(attempts > 1, "the case is meant to reject at least once");
        }
    }

    [Theory]
    [MemberData(nameof(WycheproofVerifyCases))]
    public void Wycheproof_verify(string id)
    {
        var v = Find("wycheproof-mldsa-verify.txt", id);
        MLDsaParameters p = MLDsaTests.Resolve(v["set"]);
        bool ok;
        try
        {
            ok = MLDsa.Verify(p, Hex.Decode(v["pk"]), Hex.Decode(v["msg"]), Hex.Decode(v["ctx"]), Hex.Decode(v["sig"]));
        }
        catch (ArgumentException)
        {
            // A key or a context of the wrong length is refused before verification.
            ok = false;
        }

        Assert.True((v["result"] == "pass") == ok, v["comment"]);
    }

    [Theory]
    [MemberData(nameof(WycheproofSignSeedCases))]
    public void Wycheproof_sign_from_seed(string id)
    {
        var v = Find("wycheproof-mldsa-sign-seed.txt", id);
        MLDsaParameters p = MLDsaTests.Resolve(v["set"]);
        byte[] pk = new byte[p.PublicKeyBytes];
        byte[] sk = new byte[p.PrivateKeyBytes];
        if (v["result"] == "fail")
        {
            Assert.ThrowsAny<ArgumentException>(() =>
            {
                MLDsa.GenerateKey(p, Hex.Decode(v["seed"]), pk, sk);
                SignCase(p, sk, v);
            });
            return;
        }

        MLDsa.GenerateKey(p, Hex.Decode(v["seed"]), pk, sk);
        SignCase(p, sk, v);
    }

    // Private keys of the wrong length, and ones with s1 or s2 out of range.
    [Theory]
    [MemberData(nameof(WycheproofSignNoSeedCases))]
    public void Wycheproof_sign_refuses(string id)
    {
        var v = Find("wycheproof-mldsa-sign-noseed.txt", id);
        MLDsaParameters p = MLDsaTests.Resolve(v["set"]);
        Assert.Equal("fail", v["result"]);
        Exception e = Assert.ThrowsAny<Exception>(() => SignCase(p, Hex.Decode(v["sk"]), v));
        Assert.True(e is ArgumentException or System.Security.Cryptography.CryptographicException, e.ToString());
    }

    // Signs the message of a Wycheproof case, and mu where the case gives it, and compares
    // the hash of each signature. Without rnd the case is the deterministic variant.
    private static void SignCase(MLDsaParameters p, byte[] sk, Dictionary<string, string> v)
    {
        byte[] rnd = v.TryGetValue("rnd", out string? r) ? Hex.Decode(r) : new byte[32];
        byte[] sig = new byte[p.SignatureBytes];
        if (v.TryGetValue("msg", out string? msg))
        {
            byte[] ctx = v.TryGetValue("ctx", out string? c) ? Hex.Decode(c) : [];
            if (v.ContainsKey("rnd"))
            {
                MLDsa.SignInternal(p, sk, FormatMessage(ctx, Hex.Decode(msg)), rnd, sig);
            }
            else
            {
                MLDsa.Sign(p, sk, Hex.Decode(msg), ctx, sig, deterministic: true);
            }

            Assert.Equal(v["sigHash"], Sha256(sig));
        }

        if (v.TryGetValue("mu", out string? mu))
        {
            Array.Clear(sig, 0, sig.Length);
            MLDsa.SignMu(p, sk, Hex.Decode(mu), rnd, sig);
            Assert.Equal(v["sigHash"], Sha256(sig));
        }
    }

    private static string Sha256(params byte[][] parts)
    {
        using var sha = System.Security.Cryptography.SHA256.Create();
        byte[] all = parts.SelectMany(part => part).ToArray();
        return Hex.Encode(sha.ComputeHash(all));
    }

    // M' = 0 || |ctx| || ctx || msg, FIPS 204 algorithm 2 (pure ML-DSA).
    private static byte[] FormatMessage(Dictionary<string, string> v) =>
        FormatMessage(Hex.Decode(v["ctx"]), Hex.Decode(v["msg"]));

    private static byte[] FormatMessage(byte[] ctx, byte[] msg)
    {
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
