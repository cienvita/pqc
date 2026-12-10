#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics.X86;
#endif

namespace Pqc.Tests;

public class MLDsaNttTests
{
#if NET8_0_OR_GREATER
    [Fact]
    public void Avx2_paths_match_scalar()
    {
        Assert.True(Avx2.IsSupported, "AVX2 is needed to compare the vector path with the scalar one.");

        var random = new Random(11);
        for (int round = 0; round < 200; round++)
        {
            int[] input = new int[MLDsa.N];
            int[] other = new int[MLDsa.N];
            for (int i = 0; i < input.Length; i++)
            {
                input[i] = random.Next(-(MLDsa.Q - 1), MLDsa.Q);
                other[i] = random.Next(-(MLDsa.Q - 1), MLDsa.Q);
            }

            int[] scalar = (int[])input.Clone();
            int[] vector = (int[])input.Clone();
            MLDsa.NttScalar(scalar);
            MLDsa.NttAvx2(vector);
            Assert.Equal(scalar, vector);

            scalar = (int[])input.Clone();
            vector = (int[])input.Clone();
            MLDsa.InvNttScalar(scalar);
            MLDsa.InvNttAvx2(vector);
            Assert.Equal(scalar, vector);

            MLDsa.PointwiseMultiplyScalar(input, other, scalar);
            MLDsa.PointwiseMultiply(input, other, vector);
            Assert.Equal(scalar, vector);
        }
    }

#endif

    [Fact]
    public void Inverse_undoes_forward_up_to_the_montgomery_factor()
    {
        var random = new Random(12);
        int[] input = new int[MLDsa.N];
        for (int i = 0; i < input.Length; i++)
        {
            input[i] = random.Next(0, MLDsa.Q);
        }

        int[] a = (int[])input.Clone();
        MLDsa.NttScalar(a);
        for (int i = 0; i < a.Length; i++)
        {
            a[i] %= MLDsa.Q;
        }

        MLDsa.InvNttScalar(a);

        const long Mont = (1L << 32) % MLDsa.Q;
        for (int i = 0; i < a.Length; i++)
        {
            long expected = input[i] * Mont % MLDsa.Q;
            long actual = ((a[i] % MLDsa.Q) + MLDsa.Q) % MLDsa.Q;
            Assert.Equal(expected, actual);
        }
    }
}
