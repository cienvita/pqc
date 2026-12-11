using Bcl = System.Security.Cryptography;

namespace Pqc.Tests;

// A theory that is skipped where the operating system has no ML-DSA for the BCL to call.
public sealed class BclTheoryAttribute : TheoryAttribute
{
    public BclTheoryAttribute()
    {
        if (!Bcl.MLDsa.IsSupported)
        {
            Skip = "The BCL has no ML-DSA on this system.";
        }
    }
}
