using System.Diagnostics;

namespace Pqc.Timing;

internal enum Expectation
{
    // Running time must not depend on the class.
    Constant,

    // Running time is known to depend on the class; a check that the test can see a leak,
    // or a function that is variable time by design.
    Variable,
}

internal abstract class Case
{
    public abstract string Name { get; }

    public virtual Expectation Expectation => Expectation.Constant;

    public virtual int DefaultMeasurements => 100_000;

    // Untimed: load the next input of the given class (0 fixed, 1 random) into the buffers
    // that Run reads. Both classes must go through the same buffers so that the timed code
    // sees the same addresses and cache state.
    public abstract void Prepare(int cls, Random random);

    // Timed.
    public abstract void Run();
}

internal readonly struct Result
{
    public Result(int count, double meanFixed, double meanRandom, double maxT)
    {
        Count = count;
        MeanFixed = meanFixed;
        MeanRandom = meanRandom;
        MaxT = maxT;
    }

    public int Count { get; }

    public double MeanFixed { get; }

    public double MeanRandom { get; }

    public double MaxT { get; }
}

internal static class Dudect
{
    // Timings above each of these percentiles of all measurements are dropped in turn, as
    // dudect does: interrupts and collections put a long tail on the upper end, and a leak
    // may show only below it. 100 keeps everything.
    private static readonly double[] CropPercentiles = [100, 99, 95, 90, 75, 50, 25];

    public static Result Run(Case c, int measurements, int seed)
    {
        var random = new Random(seed);

        // Let the JIT reach its final tier before anything is recorded.
        int warmup = Math.Max(2000, measurements / 10);
        for (int i = 0; i < warmup; i++)
        {
            c.Prepare(random.Next(2), random);
            c.Run();
        }

        Thread.Sleep(500);
        for (int i = 0; i < warmup; i++)
        {
            c.Prepare(random.Next(2), random);
            c.Run();
        }

        byte[] classes = new byte[measurements];
        long[] ticks = new long[measurements];
        for (int i = 0; i < measurements; i++)
        {
            int cls = random.Next(2);
            c.Prepare(cls, random);
            long start = Stopwatch.GetTimestamp();
            c.Run();
            long end = Stopwatch.GetTimestamp();
            classes[i] = (byte)cls;
            ticks[i] = end - start;
        }

        long[] sorted = (long[])ticks.Clone();
        Array.Sort(sorted);
        double maxT = 0;
        double meanFixed = 0;
        double meanRandom = 0;
        double toMicroseconds = 1e6 / Stopwatch.Frequency;
        foreach (double percentile in CropPercentiles)
        {
            long limit = sorted[Math.Min(sorted.Length - 1, (int)(sorted.Length * percentile / 100))];
            var stats = new Welch();
            for (int i = 0; i < measurements; i++)
            {
                if (percentile >= 100 || ticks[i] <= limit)
                {
                    stats.Add(classes[i], ticks[i]);
                }
            }

            if (percentile >= 100)
            {
                meanFixed = stats.Mean(0) * toMicroseconds;
                meanRandom = stats.Mean(1) * toMicroseconds;
            }

            maxT = Math.Max(maxT, Math.Abs(stats.T()));
        }

        return new Result(measurements, meanFixed, meanRandom, maxT);
    }

    // Online mean and variance per class, and Welch's t statistic between the two.
    private struct Welch
    {
        private double _n0;
        private double _n1;
        private double _mean0;
        private double _mean1;
        private double _m20;
        private double _m21;

        public void Add(int cls, double x)
        {
            if (cls == 0)
            {
                _n0++;
                double delta = x - _mean0;
                _mean0 += delta / _n0;
                _m20 += delta * (x - _mean0);
            }
            else
            {
                _n1++;
                double delta = x - _mean1;
                _mean1 += delta / _n1;
                _m21 += delta * (x - _mean1);
            }
        }

        public readonly double Mean(int cls) => cls == 0 ? _mean0 : _mean1;

        public readonly double T()
        {
            if (_n0 < 2 || _n1 < 2)
            {
                return 0;
            }

            double variance = (_m20 / (_n0 - 1) / _n0) + (_m21 / (_n1 - 1) / _n1);
            return variance == 0 ? 0 : (_mean0 - _mean1) / Math.Sqrt(variance);
        }
    }
}
