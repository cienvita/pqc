#if NET10_0_OR_GREATER
using Bcl = System.Security.Cryptography;
#endif

namespace Pqc.Tests;

public class ShakeTests
{
    [Fact]
    public void Shake128_empty_input_known_answer()
    {
        var shake = Shake.Shake128();
        byte[] output = new byte[16];
        shake.Squeeze(output);
        Assert.Equal("7F9C2BA4E88F827D616045507605853E", Hex.Encode(output));
    }

    [Fact]
    public void Shake256_empty_input_known_answer()
    {
        var shake = Shake.Shake256();
        byte[] output = new byte[16];
        shake.Squeeze(output);
        Assert.Equal("46B9DD2B0BA88D13233B3FEB743EEB24", Hex.Encode(output));
    }

    [Fact]
    public void Sha3_256_empty_input_known_answer()
    {
        var hash = Shake.Sha3_256();
        byte[] output = new byte[32];
        hash.Squeeze(output);
        Assert.Equal(
            "A7FFC6F8BF1ED76651C14756A061D662F580FF4DE43B49FA82D80A4B80F8434A",
            Hex.Encode(output));
    }

#if NET10_0_OR_GREATER
    [Theory]
    [InlineData(0, 32)]
    [InlineData(1, 1)]
    [InlineData(135, 64)]
    [InlineData(136, 136)]
    [InlineData(137, 137)]
    [InlineData(167, 168)]
    [InlineData(168, 169)]
    [InlineData(169, 500)]
    [InlineData(1000, 1000)]
    public void Matches_bcl_for_input_and_output_lengths(int inputLength, int outputLength)
    {
        Assert.True(Bcl.Shake128.IsSupported, "BCL SHAKE is needed as the reference for this test.");

        byte[] input = new byte[inputLength];
        new Random(inputLength).NextBytes(input);

        var s128 = Shake.Shake128();
        s128.Absorb(input);
        byte[] actual128 = new byte[outputLength];
        s128.Squeeze(actual128);
        Assert.Equal(Bcl.Shake128.HashData(input, outputLength), actual128);

        var s256 = Shake.Shake256();
        s256.Absorb(input);
        byte[] actual256 = new byte[outputLength];
        s256.Squeeze(actual256);
        Assert.Equal(Bcl.Shake256.HashData(input, outputLength), actual256);

        var sha3 = Shake.Sha3_512();
        sha3.Absorb(input);
        byte[] actualSha3 = new byte[64];
        sha3.Squeeze(actualSha3);
        Assert.Equal(Bcl.SHA3_512.HashData(input), actualSha3);
    }

#endif

    [Fact]
    public void Chunked_absorb_and_squeeze_match_one_shot()
    {
        byte[] input = new byte[700];
        new Random(7).NextBytes(input);

        var oneShot = Shake.Shake256();
        oneShot.Absorb(input);
        byte[] expected = new byte[900];
        oneShot.Squeeze(expected);

        var chunked = Shake.Shake256();
        for (int i = 0; i < input.Length; i += 13)
        {
            chunked.Absorb(input.AsSpan(i, Math.Min(13, input.Length - i)));
        }

        byte[] actual = new byte[900];
        for (int i = 0; i < actual.Length; i += 7)
        {
            chunked.Squeeze(actual.AsSpan(i, Math.Min(7, actual.Length - i)));
        }

        Assert.Equal(expected, actual);
    }
}
