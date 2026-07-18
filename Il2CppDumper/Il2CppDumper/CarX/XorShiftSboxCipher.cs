using System;

namespace Il2CppDumper.CarX
{
    public static class XorShiftSboxCipher
    {
        public static void Decrypt(Span<byte> data, ulong seed, ReadOnlySpan<byte> sbox)
        {
            for (int i = 0; i < data.Length; i++)
            {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                byte idx = (byte)(seed ^ (seed >> 8) ^ (seed >> 16) ^ (seed >> 24));
                data[i] ^= sbox[idx];
            }
        }
    }
}
