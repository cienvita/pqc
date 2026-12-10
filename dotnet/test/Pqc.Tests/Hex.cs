namespace Pqc.Tests;

// Upper-case hex without Convert.ToHexString, which .NET Framework lacks.
internal static class Hex
{
    public static string Encode(ReadOnlySpan<byte> bytes)
    {
        const string Digits = "0123456789ABCDEF";
        char[] chars = new char[bytes.Length * 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            chars[2 * i] = Digits[bytes[i] >> 4];
            chars[(2 * i) + 1] = Digits[bytes[i] & 0xF];
        }

        return new string(chars);
    }

    public static byte[] Decode(string hex)
    {
        byte[] bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16);
        }

        return bytes;
    }
}
