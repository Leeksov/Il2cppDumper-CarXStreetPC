using System;
using System.Buffers.Binary;

namespace Il2CppDumper.CarX
{
    public static class VariableWidthDecompressor
    {
        public static int ComputeWidth(int count)
        {
            if (count <= 255) return 1;
            if (count <= 65535) return 2;
            return 4;
        }

        public static int ReadCompressed(ReadOnlySpan<byte> data, int offset, int width)
        {
            return width switch
            {
                1 => data[offset] == 0xFF ? -1 : data[offset],
                2 => BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset)) == 0xFFFF
                    ? -1
                    : BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset)),
                _ => BinaryPrimitives.ReadInt32LittleEndian(data.Slice(offset)),
            };
        }

        /// <summary>
        /// Decompress a section of variable-width packed structs into standard fixed-width (int32) layout.
        /// compressedFields: indices of fields that are compressed (0-based within the struct).
        /// fixedFieldCount: total number of int32 fields in the output struct.
        /// width: compression width (1, 2, or 4 bytes) for compressed fields.
        /// </summary>
        public static byte[] DecompressSection(
            ReadOnlySpan<byte> compressedData,
            int compressedStride,
            int entryCount,
            int outputStride,
            int[] compressedFieldIndices,
            int width,
            int totalFields)
        {
            var output = new byte[entryCount * outputStride];

            for (int entry = 0; entry < entryCount; entry++)
            {
                int srcOff = entry * compressedStride;
                int dstOff = entry * outputStride;

                if (srcOff + compressedStride > compressedData.Length)
                    break;

                var src = compressedData.Slice(srcOff, compressedStride);
                int srcPos = 0;

                for (int f = 0; f < totalFields; f++)
                {
                    int value;
                    bool isCompressed = Array.IndexOf(compressedFieldIndices, f) >= 0;

                    if (isCompressed)
                    {
                        value = ReadCompressed(src, srcPos, width);
                        srcPos += width;
                    }
                    else
                    {
                        if (srcPos + 4 > src.Length) break;
                        value = BinaryPrimitives.ReadInt32LittleEndian(src.Slice(srcPos));
                        srcPos += 4;
                    }

                    BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(dstOff + f * 4), value);
                }
            }

            return output;
        }
    }
}
