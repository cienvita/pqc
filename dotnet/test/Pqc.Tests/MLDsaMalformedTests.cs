using System.Security.Cryptography;

namespace Pqc.Tests;

// Inputs that FIPS 204 requires to be rejected, built by altering one field of a valid
// signature or key.
public class MLDsaMalformedTests
{
    public static TheoryData<string> ParameterSets => new() { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };

    // HintBitUnpack, FIPS 204 algorithm 21, returns an error in three places and each has
    // to hold for signatures to be strongly unforgeable.
    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Verify_rejects_each_kind_of_malformed_hint(string name)
    {
        MLDsaParameters p = MLDsaTests.Resolve(name);
        Signed s = SignWithTwoHintsInOnePolynomial(p);
        int hintOffset = p.SignatureBytes - (p.Omega + p.K);
        int total = s.Signature[hintOffset + p.Omega + p.K - 1];
        Assert.True(MLDsa.Verify(p, s.PublicKey, s.Message, default, s.Signature));

        // The first polynomial with two hints, and where its indices start.
        int poly = 0;
        int start = 0;
        for (; poly < p.K; poly++)
        {
            int end = s.Signature[hintOffset + p.Omega + poly];
            if (end - start >= 2)
            {
                break;
            }

            start = end;
        }

        // Indices out of order within a polynomial.
        byte[] bad = (byte[])s.Signature.Clone();
        (bad[hintOffset + start], bad[hintOffset + start + 1]) = (bad[hintOffset + start + 1], bad[hintOffset + start]);
        Assert.False(MLDsa.Verify(p, s.PublicKey, s.Message, default, bad), "indices in decreasing order");

        // The same index twice.
        bad = (byte[])s.Signature.Clone();
        bad[hintOffset + start + 1] = bad[hintOffset + start];
        Assert.False(MLDsa.Verify(p, s.PublicKey, s.Message, default, bad), "repeated index");

        // A running count above omega.
        bad = (byte[])s.Signature.Clone();
        bad[hintOffset + p.Omega + p.K - 1] = (byte)(p.Omega + 1);
        Assert.False(MLDsa.Verify(p, s.PublicKey, s.Message, default, bad), "count above omega");

        // A running count that goes down.
        bad = (byte[])s.Signature.Clone();
        bad[hintOffset + p.Omega + poly] = (byte)(start + 2);
        for (int i = poly + 1; i < p.K; i++)
        {
            bad[hintOffset + p.Omega + i] = (byte)(start + 1);
        }

        Assert.False(MLDsa.Verify(p, s.PublicKey, s.Message, default, bad), "count that decreases");

        // A non-zero byte after the last index.
        Assert.True(total < p.Omega, "the signature needs unused hint bytes for this check");
        bad = (byte[])s.Signature.Clone();
        bad[hintOffset + total] = 1;
        Assert.False(MLDsa.Verify(p, s.PublicKey, s.Message, default, bad), "non-zero padding");

        bad = (byte[])s.Signature.Clone();
        bad[hintOffset + p.Omega - 1] = 255;
        Assert.False(MLDsa.Verify(p, s.PublicKey, s.Message, default, bad), "non-zero last padding byte");
    }

    // Not required by FIPS 204; spec/README.md records that every implementation here
    // refuses a private key whose s1 or s2 coefficients are out of range.
    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Sign_rejects_a_private_key_with_out_of_range_coefficients(string name)
    {
        MLDsaParameters p = MLDsaTests.Resolve(name);
        (_, byte[] sk) = Generate(p, 31);
        byte[] signature = new byte[p.SignatureBytes];
        const int SecretOffset = 32 + 32 + 64;
        int size = 32 * p.EtaBits;
        int allOnes = (1 << p.EtaBits) - 1;

        // First and last coefficient of s1, then of s2: the largest encodable value is above 2 * eta.
        foreach (int offset in new[] { SecretOffset, SecretOffset + (p.L * size) })
        {
            byte[] bad = (byte[])sk.Clone();
            bad[offset] |= (byte)allOnes;
            Assert.Throws<CryptographicException>(() => MLDsa.Sign(p, bad, new byte[8], default, signature));

            bad = (byte[])sk.Clone();
            bad[offset + size - 1] |= (byte)(allOnes << (8 - p.EtaBits));
            Assert.Throws<CryptographicException>(() => MLDsa.Sign(p, bad, new byte[8], default, signature));
        }

        // The smallest out-of-range value, 2 * eta + 1, in the first coefficient.
        byte[] edge = (byte[])sk.Clone();
        edge[SecretOffset] = (byte)((edge[SecretOffset] & ~allOnes) | ((2 * p.Eta) + 1));
        Assert.Throws<CryptographicException>(() => MLDsa.Sign(p, edge, new byte[8], default, signature));

        // And the largest in-range value is accepted.
        edge[SecretOffset] = (byte)((edge[SecretOffset] & ~allOnes) | (2 * p.Eta));
        MLDsa.Sign(p, edge, new byte[8], default, signature);
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Wrong_lengths_are_refused(string name)
    {
        MLDsaParameters p = MLDsaTests.Resolve(name);
        (byte[] pk, byte[] sk) = Generate(p, 32);
        byte[] signature = new byte[p.SignatureBytes];
        byte[] message = new byte[8];
        MLDsa.Sign(p, sk, message, default, signature, deterministic: true);

        Assert.Throws<ArgumentException>(() => MLDsa.Sign(p, new byte[sk.Length - 1], message, default, signature));
        Assert.Throws<ArgumentException>(() => MLDsa.Sign(p, sk, message, default, new byte[signature.Length + 1]));
        Assert.Throws<ArgumentException>(() => MLDsa.Sign(p, sk, message, new byte[256], signature));
        Assert.Throws<ArgumentException>(() => MLDsa.GenerateKey(p, new byte[31], pk, sk));

        Assert.False(MLDsa.Verify(p, new byte[pk.Length + 1], message, default, signature));
        Assert.False(MLDsa.Verify(p, pk, message, default, new byte[signature.Length - 1]));
        Assert.False(MLDsa.Verify(p, pk, message, new byte[256], signature));

        // A context of the largest length round trips.
        byte[] context = new byte[255];
        MLDsa.Sign(p, sk, message, context, signature);
        Assert.True(MLDsa.Verify(p, pk, message, context, signature));
    }

    private static Signed SignWithTwoHintsInOnePolynomial(MLDsaParameters p)
    {
        (byte[] pk, byte[] sk) = Generate(p, 30);
        byte[] signature = new byte[p.SignatureBytes];
        int hintOffset = p.SignatureBytes - (p.Omega + p.K);
        for (int n = 0; n < 100; n++)
        {
            byte[] message = [(byte)n];
            MLDsa.Sign(p, sk, message, default, signature, deterministic: true);
            int start = 0;
            for (int i = 0; i < p.K; i++)
            {
                int end = signature[hintOffset + p.Omega + i];
                if (end - start >= 2)
                {
                    return new Signed(pk, message, signature);
                }

                start = end;
            }
        }

        throw new InvalidOperationException("no signature with two hints in one polynomial");
    }

    private static (byte[] PublicKey, byte[] PrivateKey) Generate(MLDsaParameters p, int n)
    {
        byte[] seed = new byte[MLDsa.SeedBytes];
        new Random(n).NextBytes(seed);
        byte[] pk = new byte[p.PublicKeyBytes];
        byte[] sk = new byte[p.PrivateKeyBytes];
        MLDsa.GenerateKey(p, seed, pk, sk);
        return (pk, sk);
    }

    private sealed class Signed
    {
        public Signed(byte[] publicKey, byte[] message, byte[] signature)
        {
            PublicKey = publicKey;
            Message = message;
            Signature = signature;
        }

        public byte[] PublicKey { get; }

        public byte[] Message { get; }

        public byte[] Signature { get; }
    }
}
