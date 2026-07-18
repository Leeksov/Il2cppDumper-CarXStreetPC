using System;
using System.Buffers.Binary;

namespace Il2CppDumper.CarX
{
    public static class XxteaCipher
    {
        private const uint Delta = 0x9E3779B9;

        public static byte[] Decrypt(ReadOnlySpan<byte> encrypted, string keyStr, int postSwapA, int postSwapB, byte postXor1Val, int postXor1Off, byte postXor2Val, int postXor2Off)
        {
            var keyBytes = System.Text.Encoding.ASCII.GetBytes(keyStr);
            var k = BuildKey(keyBytes);

            int n = encrypted.Length / 4;
            var v = new uint[n];
            for (int i = 0; i < n; i++)
                v[i] = BinaryPrimitives.ReadUInt32LittleEndian(encrypted.Slice(i * 4, 4));

            int rounds = 6 + 52 / n;
            uint s = (uint)(rounds * Delta);
            uint y = v[0];

            while (s != 0)
            {
                uint e = (s >> 2) & 3;
                for (int p = n - 1; p > 0; p--)
                {
                    uint z = v[p - 1];
                    v[p] -= MX(s, y, z, p, e, k);
                    y = v[p];
                }
                uint zz = v[n - 1];
                v[0] -= MX(s, y, zz, 0, e, k);
                y = v[0];
                s -= Delta;
            }

            var dec = new byte[encrypted.Length];
            for (int i = 0; i < n; i++)
                BinaryPrimitives.WriteUInt32LittleEndian(dec.AsSpan(i * 4, 4), v[i]);

            // Post-processing
            (dec[postSwapA], dec[postSwapB]) = (dec[postSwapB], dec[postSwapA]);
            dec[postXor1Off] ^= postXor1Val;
            dec[postXor2Off] ^= postXor2Val;

            return dec;
        }

        private static uint MX(uint s, uint y, uint z, int p, uint e, uint[] k)
        {
            return ((y ^ s) + (k[(p & 3) ^ e] ^ z)) ^ ((4 * y ^ (z >> 5)) + ((y >> 3) ^ (16 * z)));
        }

        private static uint[] BuildKey(byte[] keyBytes)
        {
            // CarX non-standard key schedule: k[0] uses keyBytes[6] instead of keyBytes[3]
            return new uint[]
            {
                (uint)(keyBytes[0] | (keyBytes[1] << 8) | (keyBytes[2] << 16) | (keyBytes[6] << 24)),
                (uint)(keyBytes[4] | (keyBytes[5] << 8) | (keyBytes[6] << 16) | (keyBytes[7] << 24)),
                (uint)(keyBytes[8] | (keyBytes[9] << 8) | (keyBytes[10] << 16) | (keyBytes[11] << 24)),
                (uint)(keyBytes[12] | (keyBytes[13] << 8) | (keyBytes[14] << 16) | (keyBytes[15] << 24)),
            };
        }
    }
}
