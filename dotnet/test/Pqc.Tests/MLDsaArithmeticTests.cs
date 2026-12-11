namespace Pqc.Tests;

// The branch-free arithmetic checked against the definitions in FIPS 204, written here the
// obvious way with % and comparisons.
public class MLDsaArithmeticTests
{
    private const int Q = MLDsa.Q;

    public static TheoryData<string> ParameterSets => new() { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };

    [Fact]
    public void Freeze_and_center_reduce_mod_q()
    {
        // Reduce32 takes any a up to 2^31 - 2^22 - 1.
        const long Max = (1L << 31) - (1L << 22) - 1;
        for (long a = int.MinValue; a <= Max; a += 509)
        {
            CheckReduction((int)a);
        }

        foreach (int centre in new[] { int.MinValue + 1024, -9 * Q, -Q, -(Q - 1) / 2, 0, (Q - 1) / 2, Q, 9 * Q, (int)Max - 1024 })
        {
            for (int a = centre - 1024; a <= centre + 1024; a++)
            {
                CheckReduction(a);
            }
        }
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Decompose_matches_algorithm_36_for_every_input(string name)
    {
        MLDsaParameters p = MLDsaTests.Resolve(name);
        int alpha = 2 * p.Gamma2;
        for (int r = 0; r < Q; r++)
        {
            int r0 = ModPlusMinus(r, alpha);
            int r1;
            if (r - r0 == Q - 1)
            {
                r1 = 0;
                r0--;
            }
            else
            {
                r1 = (r - r0) / alpha;
            }

            MLDsa.Decompose(p, r, out int high, out int low);
            if (high != r1 || low != r0)
            {
                Assert.Fail($"Decompose({r}) gave ({high}, {low}), expected ({r1}, {r0})");
            }
        }
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void UseHint_matches_algorithm_40_for_every_input(string name)
    {
        MLDsaParameters p = MLDsaTests.Resolve(name);
        int m = (Q - 1) / (2 * p.Gamma2);
        for (int r = 0; r < Q; r++)
        {
            MLDsa.Decompose(p, r, out int r1, out int r0);
            int expected = r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m;
            if (MLDsa.UseHint(p, r, 0) != r1 || MLDsa.UseHint(p, r, 1) != expected)
            {
                Assert.Fail($"UseHint({r}) gave {MLDsa.UseHint(p, r, 0)} and {MLDsa.UseHint(p, r, 1)}, expected {r1} and {expected}");
            }
        }
    }

    [Fact]
    public void MontgomeryReduce_divides_by_two_to_the_32()
    {
        // Contract: |a| < 2^31 * Q, result in (-Q, Q) and congruent to a * 2^-32.
        const long Limit = (1L << 31) * Q;
        var random = new Random(21);
        byte[] bytes = new byte[8];
        for (int i = 0; i < 2_000_000; i++)
        {
            random.NextBytes(bytes);
            CheckMontgomery(BitConverter.ToInt64(bytes, 0) % Limit);
        }

        foreach (long edge in new[] { 0, 1, -1, Q, -Q, (long)Q * Q, -(long)Q * Q, Limit - 1, 1 - Limit, 1L << 32, -(1L << 32) })
        {
            CheckMontgomery(edge);
        }
    }

    [Fact]
    public void Mod5_matches_the_remainder_on_its_whole_domain()
    {
        for (int x = 0; x < 15; x++)
        {
            Assert.Equal(x % 5, MLDsa.Mod5(x));
        }
    }

    [Fact]
    public void Multiply_is_the_64_bit_product_in_a_32_bit_process_too()
    {
        // Multiply has a second formulation for 32-bit processes; this checks whichever one
        // the test process runs, and the formulation itself independently of the process.
        int[] edges = [0, 1, -1, 2, -2, Q, -Q, 9 * Q, -9 * Q, 0x7FFF, 0x8000, 0xFFFF, 0x10000, int.MaxValue, int.MinValue, int.MinValue + 1];
        var random = new Random(24);
        for (int i = 0; i < 2_000_000 + (edges.Length * edges.Length); i++)
        {
            int a = i < edges.Length * edges.Length ? edges[i / edges.Length] : random.Next(int.MinValue, int.MaxValue);
            int b = i < edges.Length * edges.Length ? edges[i % edges.Length] : random.Next(int.MinValue, int.MaxValue);
            long expected = (long)a * b;

            ulong product = (ulong)(uint)a * (uint)b;
            uint high = (uint)(product >> 32) - (uint)((a >> 31) & b) - (uint)((b >> 31) & a);
            long corrected = (long)(((ulong)high << 32) | (uint)product);
            if (MLDsa.Multiply(a, b) != expected || corrected != expected)
            {
                Assert.Fail($"Multiply({a}, {b}) = {MLDsa.Multiply(a, b)}, unsigned form {corrected}, expected {expected}");
            }
        }
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void ExceedsNorm_is_true_from_the_bound_upwards(string name)
    {
        MLDsaParameters p = MLDsaTests.Resolve(name);
        int[] poly = new int[MLDsa.N];
        foreach (int bound in new[] { p.Gamma1 - p.Beta, p.Gamma2 - p.Beta, p.Gamma2 })
        {
            foreach (int value in new[] { 0, 1, bound - 1, bound, bound + 1, (Q - 1) / 2 })
            {
                foreach (int position in new[] { 0, 7, 8, 255 })
                {
                    Array.Clear(poly, 0, poly.Length);
                    poly[position] = value;
                    Assert.Equal(value >= bound, MLDsa.ExceedsNorm(poly, bound));
                    poly[position] = -value;
                    Assert.Equal(value >= bound, MLDsa.ExceedsNorm(poly, bound));
                }
            }
        }
    }

    [Fact]
    public void Ntt_outputs_stay_inside_the_documented_bounds()
    {
        // Ntt: |input| < Q gives |output| < 9Q. InvNtt: |input| < Q gives |output| < Q.
        var random = new Random(22);
        int[] a = new int[MLDsa.N];
        for (int round = 0; round < 500; round++)
        {
            for (int i = 0; i < a.Length; i++)
            {
                a[i] = (round % 4) switch
                {
                    0 => Q - 1,
                    1 => -(Q - 1),
                    2 => random.Next(2) == 0 ? Q - 1 : -(Q - 1),
                    _ => random.Next(-(Q - 1), Q),
                };
            }

            int[] forward = (int[])a.Clone();
            MLDsa.Ntt(forward);
            Assert.All(forward, x => Assert.InRange(x, (-9 * Q) + 1, (9 * Q) - 1));

            forward = (int[])a.Clone();
            MLDsa.NttScalar(forward);
            Assert.All(forward, x => Assert.InRange(x, (-9 * Q) + 1, (9 * Q) - 1));

            int[] inverse = (int[])a.Clone();
            MLDsa.InvNtt(inverse);
            Assert.All(inverse, x => Assert.InRange(x, -(Q - 1), Q - 1));

            inverse = (int[])a.Clone();
            MLDsa.InvNttScalar(inverse);
            Assert.All(inverse, x => Assert.InRange(x, -(Q - 1), Q - 1));
        }
    }

#if NET8_0_OR_GREATER
    [Fact]
    public void Pointwise_multiply_matches_scalar_on_ntt_sized_inputs()
    {
        // Callers pass forward NTT output, below 9Q in absolute value, on both sides.
        Assert.True(System.Runtime.Intrinsics.X86.Avx2.IsSupported, "AVX2 is needed to compare the vector path with the scalar one.");

        const int Bound = 9 * Q;
        var random = new Random(23);
        int[] a = new int[MLDsa.N];
        int[] b = new int[MLDsa.N];
        int[] scalar = new int[MLDsa.N];
        int[] vector = new int[MLDsa.N];
        for (int round = 0; round < 2000; round++)
        {
            for (int i = 0; i < MLDsa.N; i++)
            {
                a[i] = round < 4 ? ((round & 1) == 0 ? Bound - 1 : 1 - Bound) : random.Next(1 - Bound, Bound);
                b[i] = round < 4 ? ((round & 2) == 0 ? Bound - 1 : 1 - Bound) : random.Next(1 - Bound, Bound);
            }

            MLDsa.PointwiseMultiplyScalar(a, b, scalar);
            MLDsa.PointwiseMultiply(a, b, vector);
            Assert.Equal(scalar, vector);
        }
    }

#endif
    private static void CheckReduction(int a)
    {
        int expected = (int)((((long)a % Q) + Q) % Q);
        int frozen = MLDsa.Freeze(a);
        int centred = MLDsa.Center(a);
        if (frozen != expected || centred != (expected > (Q - 1) / 2 ? expected - Q : expected))
        {
            Assert.Fail($"Freeze({a}) = {frozen}, Center({a}) = {centred}, a mod q = {expected}");
        }
    }

    private static void CheckMontgomery(long a)
    {
        int r = MLDsa.MontgomeryReduce(a);
        if (r <= -Q || r >= Q || (((long)r << 32) - a) % Q != 0)
        {
            Assert.Fail($"MontgomeryReduce({a}) = {r}");
        }
    }

    // r mod+- alpha in (-alpha/2, alpha/2].
    private static int ModPlusMinus(int r, int alpha)
    {
        int r0 = r % alpha;
        return r0 > alpha / 2 ? r0 - alpha : r0;
    }
}
