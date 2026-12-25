// Conformance harness. Reads one command per line on stdin and writes one
// result line on stdout. The protocol is described in spec/README.md.

using Pqc;
using CryptographicException = System.Security.Cryptography.CryptographicException;

using var input = new StreamReader(Console.OpenStandardInput());
using var output = new StreamWriter(Console.OpenStandardOutput()) { NewLine = "\n" };

while (input.ReadLine() is { } line)
{
    string[] command = line.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    if (command.Length == 0)
    {
        continue;
    }

    string result;
    try
    {
        result = Run(command);
    }
    catch (Exception e) when (e is ArgumentException or FormatException or CryptographicException)
    {
        result = "error " + e.Message.ReplaceLineEndings(" ");
    }

    output.WriteLine(result);
    output.Flush();
}

static string Run(string[] args)
{
    switch (args)
    {
        case ["shake", var alg, var msg, var outLen]:
        {
            Shake shake = alg switch
            {
                "SHAKE128" => Shake.Shake128(),
                "SHAKE256" => Shake.Shake256(),
                "SHA3-256" => Shake.Sha3_256(),
                "SHA3-512" => Shake.Sha3_512(),
                _ => throw new ArgumentException("unknown algorithm"),
            };
            int length = int.Parse(outLen);
            if (length is < 0 or > 1 << 20)
            {
                throw new ArgumentException("bad output length");
            }

            byte[] digest = new byte[length];
            shake.Absorb(Hex(msg));
            shake.Squeeze(digest);
            return Convert.ToHexString(digest);
        }

        case ["keygen", var set, var seed]:
        {
            MLDsaParameters p = Parameters(set);
            byte[] pk = new byte[p.PublicKeyBytes];
            byte[] sk = new byte[p.PrivateKeyBytes];
            MLDsa.GenerateKey(p, Hex(seed), pk, sk);
            return Convert.ToHexString(pk) + " " + Convert.ToHexString(sk);
        }

        case ["sign", var set, var sk, var msg, var ctx, var rnd]:
        {
            MLDsaParameters p = Parameters(set);
            byte[] key = Hex(sk);
            byte[] context = Hex(ctx);
            byte[] random = Hex(rnd);
            if (key.Length != p.PrivateKeyBytes || random.Length != 32 || context.Length > 255)
            {
                throw new ArgumentException("bad private key, rnd or context length");
            }

            // The public Sign draws rnd itself, so build M' here and use the internal entry point.
            byte[] formatted = [0, (byte)context.Length, .. context, .. Hex(msg)];
            byte[] sig = new byte[p.SignatureBytes];
            MLDsa.SignInternal(p, key, formatted, random, sig);
            return Convert.ToHexString(sig);
        }

        case [("sign-internal" or "sign-mu") and var op, var set, var sk, var data, var rnd]:
        {
            MLDsaParameters p = Parameters(set);
            byte[] key = Hex(sk);
            byte[] input = Hex(data);
            byte[] random = Hex(rnd);
            if (key.Length != p.PrivateKeyBytes || random.Length != 32 || (op == "sign-mu" && input.Length != 64))
            {
                throw new ArgumentException("bad private key, rnd or mu length");
            }

            byte[] sig = new byte[p.SignatureBytes];
            int passes = op == "sign-mu"
                ? MLDsa.SignMu(p, key, input, random, sig)
                : MLDsa.SignInternal(p, key, input, random, sig);
            return Convert.ToHexString(sig) + " " + passes;
        }

        case ["verify", var set, var pk, var msg, var ctx, var sig]:
            return MLDsa.Verify(Parameters(set), Hex(pk), Hex(msg), Hex(ctx), Hex(sig)) ? "true" : "false";

        default:
            throw new ArgumentException("unknown command");
    }
}

static byte[] Hex(string text) => text == "-" ? [] : Convert.FromHexString(text);

static MLDsaParameters Parameters(string name) => name switch
{
    "ML-DSA-44" => MLDsaParameters.MLDsa44,
    "ML-DSA-65" => MLDsaParameters.MLDsa65,
    "ML-DSA-87" => MLDsaParameters.MLDsa87,
    _ => throw new ArgumentException("unknown parameter set"),
};
