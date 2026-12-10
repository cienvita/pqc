#if NET10_0_OR_GREATER
using Bcl = System.Security.Cryptography;
#endif

namespace Pqc.Tests;

public class MLDsaTests
{
    public static TheoryData<string> ParameterSets => new() { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Sign_then_verify_round_trips(string name)
    {
        MLDsaParameters p = Resolve(name);
        (byte[] pk, byte[] sk) = Generate(p, 1);
        byte[] message = "round trip"u8.ToArray();
        byte[] context = "ctx"u8.ToArray();

        byte[] sig = new byte[p.SignatureBytes];
        MLDsa.Sign(p, sk, message, context, sig);

        Assert.True(MLDsa.Verify(p, pk, message, context, sig));
        Assert.False(MLDsa.Verify(p, pk, "round trip!"u8, context, sig));
        Assert.False(MLDsa.Verify(p, pk, message, "other"u8, sig));
        Assert.False(MLDsa.Verify(p, pk, message, default, sig));

        (byte[] otherPk, _) = Generate(p, 2);
        Assert.False(MLDsa.Verify(p, otherPk, message, context, sig));
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Deterministic_signing_is_repeatable_and_hedged_is_not(string name)
    {
        MLDsaParameters p = Resolve(name);
        (_, byte[] sk) = Generate(p, 3);
        byte[] message = new byte[100];

        byte[] sig1 = new byte[p.SignatureBytes];
        byte[] sig2 = new byte[p.SignatureBytes];
        MLDsa.Sign(p, sk, message, default, sig1, deterministic: true);
        MLDsa.Sign(p, sk, message, default, sig2, deterministic: true);
        Assert.Equal(sig1, sig2);

        MLDsa.Sign(p, sk, message, default, sig2);
        Assert.NotEqual(sig1, sig2);
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Any_flipped_signature_bit_region_fails_verification(string name)
    {
        MLDsaParameters p = Resolve(name);
        (byte[] pk, byte[] sk) = Generate(p, 4);
        byte[] message = "tamper"u8.ToArray();
        byte[] sig = new byte[p.SignatureBytes];
        MLDsa.Sign(p, sk, message, default, sig, deterministic: true);

        for (int i = 0; i < sig.Length; i += 17)
        {
            byte[] bad = (byte[])sig.Clone();
            bad[i] ^= 0x01;
            Assert.False(MLDsa.Verify(p, pk, message, default, bad), $"byte {i}");
        }

        Assert.False(MLDsa.Verify(p, pk, message, default, sig.AsSpan(0, sig.Length - 1)));
    }

#if NET10_0_OR_GREATER
    // The BCL reference exists only on .NET 10; VectorTests covers every target framework.
    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Key_generation_matches_bcl(string name)
    {
        Assert.True(Bcl.MLDsa.IsSupported, "BCL ML-DSA is needed as the reference for this test.");
        MLDsaParameters p = Resolve(name);

        for (int i = 0; i < 20; i++)
        {
            byte[] seed = Seed(100 + i);
            byte[] pk = new byte[p.PublicKeyBytes];
            byte[] sk = new byte[p.PrivateKeyBytes];
            MLDsa.GenerateKey(p, seed, pk, sk);

            using Bcl.MLDsa reference = Bcl.MLDsa.ImportMLDsaPrivateSeed(BclAlgorithm(name), seed);
            Assert.Equal(reference.ExportMLDsaPublicKey(), pk);
            Assert.Equal(reference.ExportMLDsaPrivateKey(), sk);
        }
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Signatures_interoperate_with_bcl(string name)
    {
        Assert.True(Bcl.MLDsa.IsSupported, "BCL ML-DSA is needed as the reference for this test.");
        MLDsaParameters p = Resolve(name);
        var random = new Random(5);

        for (int i = 0; i < 50; i++)
        {
            byte[] seed = Seed(200 + i);
            (byte[] pk, byte[] sk) = Generate(p, 200 + i);
            byte[] message = new byte[random.Next(0, 300)];
            random.NextBytes(message);
            byte[] context = new byte[i % 3 == 0 ? 0 : random.Next(1, 256)];
            random.NextBytes(context);

            using Bcl.MLDsa reference = Bcl.MLDsa.ImportMLDsaPrivateSeed(BclAlgorithm(name), seed);

            byte[] ours = new byte[p.SignatureBytes];
            MLDsa.Sign(p, sk, message, context, ours, deterministic: i % 2 == 0);
            Assert.True(reference.VerifyData(message, ours, context), $"BCL rejected our signature, iteration {i}");

            byte[] theirs = reference.SignData(message, context);
            Assert.True(MLDsa.Verify(p, pk, message, context, theirs), $"We rejected the BCL signature, iteration {i}");
        }
    }

#endif

    internal static MLDsaParameters Resolve(string name) => name switch
    {
        "ML-DSA-44" => MLDsaParameters.MLDsa44,
        "ML-DSA-65" => MLDsaParameters.MLDsa65,
        "ML-DSA-87" => MLDsaParameters.MLDsa87,
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

#if NET10_0_OR_GREATER
    private static Bcl.MLDsaAlgorithm BclAlgorithm(string name) => name switch
    {
        "ML-DSA-44" => Bcl.MLDsaAlgorithm.MLDsa44,
        "ML-DSA-65" => Bcl.MLDsaAlgorithm.MLDsa65,
        "ML-DSA-87" => Bcl.MLDsaAlgorithm.MLDsa87,
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };
#endif

    private static byte[] Seed(int n)
    {
        byte[] seed = new byte[MLDsa.SeedBytes];
        new Random(n).NextBytes(seed);
        return seed;
    }

    private static (byte[] PublicKey, byte[] PrivateKey) Generate(MLDsaParameters p, int n)
    {
        byte[] pk = new byte[p.PublicKeyBytes];
        byte[] sk = new byte[p.PrivateKeyBytes];
        MLDsa.GenerateKey(p, Seed(n), pk, sk);
        return (pk, sk);
    }
}
