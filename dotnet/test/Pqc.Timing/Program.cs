using System.Diagnostics;
using System.Runtime.InteropServices;
using Pqc;
using Pqc.Timing;

// Timing leak detection in the manner of dudect (Reparaz, Balasch, Verbauwhede, 2017):
// time an operation on inputs of two classes, one fixed and one random, in random order,
// and compare the two sets of timings with Welch's t-test. A large |t| means the running
// time depends on the input. See README.md in this directory.
int measurements = 0;
double threshold = 10;
var filters = new List<string>();
bool list = false;
for (int i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--n":
            measurements = int.Parse(args[++i]);
            break;
        case "--threshold":
            threshold = double.Parse(args[++i], System.Globalization.CultureInfo.InvariantCulture);
            break;
        case "--list":
            list = true;
            break;
        default:
            filters.Add(args[i]);
            break;
    }
}

List<Case> cases = Cases.All();
if (list)
{
    foreach (Case c in cases)
    {
        Console.WriteLine($"{c.Name,-34}{c.Expectation}");
    }

    return 0;
}

try
{
    // One core and a raised priority cut the noise from migration and preemption.
    using Process self = Process.GetCurrentProcess();
    self.PriorityClass = ProcessPriorityClass.High;
    if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) || RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
    {
#pragma warning disable CA1416 // guarded by the platform check above
        self.ProcessorAffinity = (IntPtr)(1L << (Environment.ProcessorCount > 2 ? 2 : 0));
#pragma warning restore CA1416
    }
}
catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception or PlatformNotSupportedException)
{
    Console.WriteLine($"# could not set priority or affinity: {e.Message}");
}

Console.WriteLine($"# {RuntimeInformation.FrameworkDescription}, {RuntimeInformation.ProcessArchitecture}, " +
    $"{(Stopwatch.Frequency / 1e6):F1} MHz timer, |t| threshold {threshold}");
Console.WriteLine($"{"case",-34}{"n",9}{"fixed us",11}{"random us",11}{"max |t|",10}  result");

int unexpected = 0;
foreach (Case c in cases)
{
    if (filters.Count > 0 && !filters.Exists(f => c.Name.StartsWith(f, StringComparison.Ordinal)))
    {
        continue;
    }

    Result r = Dudect.Run(c, measurements > 0 ? measurements : c.DefaultMeasurements, seed: 1);
    bool leak = r.MaxT >= threshold;
    string verdict = (leak, c.Expectation) switch
    {
        (false, Expectation.Constant) => "ok",
        (true, Expectation.Constant) => "LEAK",
        (true, Expectation.Variable) => "varies, as expected",
        _ => "NO DIFFERENCE, expected one",
    };
    if (leak != (c.Expectation == Expectation.Variable))
    {
        unexpected++;
    }

    Console.WriteLine($"{c.Name,-34}{r.Count,9}{r.MeanFixed,11:F3}{r.MeanRandom,11:F3}{r.MaxT,10:F2}  {verdict}");
}

return unexpected == 0 ? 0 : 1;
