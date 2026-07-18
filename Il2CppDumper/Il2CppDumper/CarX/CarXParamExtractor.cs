using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace Il2CppDumper.CarX
{
    public class CarXEncryptionParams
    {
        public int TocSize;
        public ulong TocSeed;
        public byte[] Sbox; // 256 bytes
        public CarXSectionParam[] Sections;
    }

    public class CarXSectionParam
    {
        public ulong Seed;
        public int TocOffsetField; // byte offset in TOC for section file-offset
        public int TocSizeField;   // byte offset in TOC for section size
        public int BaseOffset;     // signed offset added to file position
    }

    public static class CarXParamExtractor
    {
        public static CarXEncryptionParams Extract(byte[] peBytes)
        {
            var sections = ParsePeSections(peBytes);
            var textSection = sections.FirstOrDefault(s => s.Name == ".text") ?? sections.FirstOrDefault(s => s.Name == "il2cpp");
            var rdataSection = sections.FirstOrDefault(s => s.Name == ".rdata");

            if (textSection == null)
                return null;

            // Step 1: Find the init function by searching for "global-metadata.dat" built as
            // immediate MOV instructions on the stack: mov [reg+off], 626F6C67h ("glob")
            // The pattern is: C7 4x xx 67 6C 6F 62 (mov [rsp/rax+disp8], "glob")
            // or: C7 40 xx 67 6C 6F 62
            var globBytes = new byte[] { 0x67, 0x6C, 0x6F, 0x62 }; // "glob" in little-endian
            int funcRef = -1;
            foreach (var sec in sections)
            {
                if (sec.Name != ".text" && sec.Name != "il2cpp") continue;
                int end = sec.FileOffset + sec.FileSize - 8;
                for (int i = sec.FileOffset; i < end; i++)
                {
                    // mov dword ptr [reg+disp], 626F6C67h
                    if (peBytes[i] == 0xC7 && peBytes[i + 3] == globBytes[0] && peBytes[i + 4] == globBytes[1]
                        && peBytes[i + 5] == globBytes[2] && peBytes[i + 6] == globBytes[3])
                    {
                        funcRef = i;
                        break;
                    }
                }
                if (funcRef >= 0) break;
            }
            if (funcRef < 0)
                return null;

            // Step 3: Find the function boundaries
            int funcFileOff = FindFunctionStart(peBytes, funcRef, textSection);
            int funcEnd = FindFunctionEnd(peBytes, funcRef, textSection);

            // Step 4: Extract MOV r64, imm64 (seeds)
            var seeds = ExtractImm64Values(peBytes, funcFileOff, funcEnd);
            if (seeds.Count < 2)
                return null;

            // Step 5: Find S-box in .rdata (256-byte permutation of 0-255)
            var sbox = FindSbox(peBytes, rdataSection.FileOffset, rdataSection.FileSize);
            if (sbox == null)
                return null;

            // Step 6: Extract TOC size (first mov ecx, imm32 in the function before first call)
            int tocSize = ExtractTocSize(peBytes, funcFileOff, funcEnd);
            if (tocSize <= 0)
                tocSize = 1524; // fallback

            // Step 7: Extract section parameters (TOC field offsets and BASE values)
            var sectionParams = ExtractSectionParams(peBytes, funcFileOff, funcEnd, seeds.Count - 1);

            var result = new CarXEncryptionParams
            {
                TocSize = tocSize,
                TocSeed = seeds[0],
                Sbox = sbox,
                Sections = new CarXSectionParam[seeds.Count - 1]
            };

            for (int i = 0; i < result.Sections.Length; i++)
            {
                result.Sections[i] = new CarXSectionParam
                {
                    Seed = seeds[i + 1],
                    TocOffsetField = sectionParams != null && i < sectionParams.Count ? sectionParams[i].OffField : 0,
                    TocSizeField = sectionParams != null && i < sectionParams.Count ? sectionParams[i].SizeField : 0,
                    BaseOffset = sectionParams != null && i < sectionParams.Count ? sectionParams[i].Base : 0,
                };
            }

            return result;
        }

        public static List<PeSection> GetPeSections(byte[] pe) => ParsePeSections(pe);

        public static int RvaToFileOffset(List<PeSection> sections, byte[] pe, ulong va)
        {
            int peOff = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(0x3C));
            ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(peOff + 24));
            ulong imageBase = magic == 0x20B
                ? BinaryPrimitives.ReadUInt64LittleEndian(pe.AsSpan(peOff + 24 + 24))
                : BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(peOff + 24 + 28));
            ulong rva = va - imageBase;
            foreach (var sec in sections)
            {
                if (rva >= sec.VirtualAddress && rva < sec.VirtualAddress + sec.VirtualSize)
                    return (int)(rva - sec.VirtualAddress) + sec.FileOffset;
            }
            return -1;
        }

        #region PE Parsing

        public class PeSection
        {
            public string Name;
            public uint VirtualAddress;
            public uint VirtualSize;
            public int FileOffset;
            public int FileSize;
        }

        private static List<PeSection> ParsePeSections(byte[] pe)
        {
            var result = new List<PeSection>();
            if (pe.Length < 64) return result;

            int peOff = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(0x3C));
            if (peOff < 0 || peOff + 24 >= pe.Length) return result;
            if (pe[peOff] != 'P' || pe[peOff + 1] != 'E') return result;

            ushort numSections = BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(peOff + 6));
            ushort optHeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(peOff + 20));
            int sectionTableOff = peOff + 24 + optHeaderSize;

            for (int i = 0; i < numSections; i++)
            {
                int off = sectionTableOff + i * 40;
                if (off + 40 > pe.Length) break;

                var nameBytes = pe.AsSpan(off, 8);
                int nameEnd = nameBytes.IndexOf((byte)0);
                string name = Encoding.ASCII.GetString(nameBytes.Slice(0, nameEnd < 0 ? 8 : nameEnd));

                result.Add(new PeSection
                {
                    Name = name,
                    VirtualSize = BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(off + 8)),
                    VirtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(off + 12)),
                    FileSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(off + 16)),
                    FileOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(off + 20)),
                });
            }
            return result;
        }

        #endregion

        #region Pattern Search

        private static int FindPattern(byte[] data, int start, int length, byte[] pattern)
        {
            int end = Math.Min(start + length - pattern.Length, data.Length - pattern.Length);
            for (int i = start; i <= end; i++)
            {
                bool match = true;
                for (int j = 0; j < pattern.Length; j++)
                {
                    if (data[i + j] != pattern[j]) { match = false; break; }
                }
                if (match) return i;
            }
            return -1;
        }

        private static int FindLeaReference(byte[] pe, List<PeSection> sections, uint targetRva)
        {
            // Search all executable sections for LEA reg, [rip+disp32]
            // Encoding: 48 8D xx yy yy yy yy (REX.W LEA r64, [rip+disp32])
            foreach (var sec in sections)
            {
                if (sec.Name != ".text" && sec.Name != "il2cpp") continue;
                int end = sec.FileOffset + sec.FileSize - 7;
                for (int i = sec.FileOffset; i < end; i++)
                {
                    // Check for LEA with RIP-relative addressing (ModRM byte has mod=00, rm=101)
                    if ((pe[i] == 0x48 || pe[i] == 0x4C) && pe[i + 1] == 0x8D)
                    {
                        byte modrm = pe[i + 2];
                        if ((modrm & 0xC7) == 0x05) // mod=00, rm=101 (RIP-relative)
                        {
                            int disp = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(i + 3));
                            int instrLen = 7;
                            uint instrRva = (uint)(i - sec.FileOffset + sec.VirtualAddress);
                            uint computedRva = (uint)(instrRva + instrLen + disp);
                            if (computedRva == targetRva)
                                return i;
                        }
                    }
                }
            }
            return -1;
        }

        private static int FindFunctionStart(byte[] pe, int refOffset, PeSection section)
        {
            // Scan backward from reference to find function prologue (push rbx / sub rsp, xx / mov [rsp+...])
            int limit = Math.Max(refOffset - 0x200, section.FileOffset);
            for (int i = refOffset - 1; i >= limit; i--)
            {
                // Common prologues: 40 53 (push rbx), 48 89 5C 24 (mov [rsp+..], rbx), CC (int3 padding)
                if (pe[i] == 0xCC && i + 1 < pe.Length && pe[i + 1] != 0xCC)
                    return i + 1;
            }
            return Math.Max(refOffset - 0x100, section.FileOffset);
        }

        private static int FindFunctionEnd(byte[] pe, int refOffset, PeSection section)
        {
            // Scan forward to find end (CC CC padding or section end)
            int limit = Math.Min(refOffset + 0x1000, section.FileOffset + section.FileSize);
            for (int i = refOffset + 4; i < limit - 1; i++)
            {
                if (pe[i] == 0xCC && pe[i + 1] == 0xCC)
                    return i;
            }
            return limit;
        }

        #endregion

        #region Constant Extraction

        private static List<ulong> ExtractImm64Values(byte[] pe, int start, int end)
        {
            var results = new List<ulong>();
            for (int i = start; i < end - 10; i++)
            {
                // REX.W MOV r64, imm64: 48 B8-BF or 49 B8-BF
                byte rex = pe[i];
                if (rex != 0x48 && rex != 0x49) continue;
                byte op = pe[i + 1];
                if (op < 0xB8 || op > 0xBF) continue;

                ulong val = BinaryPrimitives.ReadUInt64LittleEndian(pe.AsSpan(i + 2));
                // Filter: must look like a random seed (high entropy, not an address)
                if (val > 0x1000000000000 && val < 0xFFFFFFFFFFFFFFFF && BitCount(val) > 20 && BitCount(val) < 44)
                {
                    results.Add(val);
                    i += 9; // skip this instruction
                }
            }
            return results;
        }

        private static int BitCount(ulong v)
        {
            int c = 0;
            while (v != 0) { c += (int)(v & 1); v >>= 1; }
            return c;
        }

        private static int ExtractTocSize(byte[] pe, int funcStart, int funcEnd)
        {
            // Look for MOV r32, imm32 (B8-BF xx xx xx xx) early in the function
            // The TOC size is typically the first constant in range 500-10000
            int searchEnd = Math.Min(funcStart + 0x100, funcEnd);
            for (int i = funcStart; i < searchEnd - 5; i++)
            {
                byte op = pe[i];
                // MOV EAX..EDI, imm32 (B8-BF)
                if (op >= 0xB8 && op <= 0xBF)
                {
                    int val = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(i + 1));
                    if (val > 500 && val < 10000)
                        return val;
                }
                // MOV ECX, imm32 with REX (41 B8-BF for R8D-R15D)
                if (op == 0x41 && i + 5 < searchEnd && pe[i + 1] >= 0xB8 && pe[i + 1] <= 0xBF)
                {
                    int val = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(i + 2));
                    if (val > 500 && val < 10000)
                        return val;
                }
            }
            return -1;
        }

        private static byte[] FindSbox(byte[] pe, int rdataStart, int rdataSize)
        {
            // Search for a 256-byte block that is a permutation of 0-255
            int end = rdataStart + rdataSize - 256;
            for (int i = rdataStart; i <= end; i++)
            {
                if (IsPermutation256(pe, i))
                    return pe.AsSpan(i, 256).ToArray();
            }
            return null;
        }

        private static bool IsPermutation256(byte[] data, int offset)
        {
            Span<bool> seen = stackalloc bool[256];
            seen.Clear();
            for (int i = 0; i < 256; i++)
            {
                byte b = data[offset + i];
                if (seen[b]) return false;
                seen[b] = true;
            }
            return true;
        }

        #endregion

        #region Registration Address Detection

        public static (ulong codeReg, ulong metaReg) FindRegistrations(byte[] pe)
        {
            var sections = ParsePeSections(pe);
            // Search for the small registration function: 3 LEA rip-relative + CALL
            // Pattern: 48 8D 0D xx xx xx xx  48 8D 15 xx xx xx xx  4C 8D 05 xx xx xx xx  E8 xx xx xx xx
            // (lea rcx,[rip+d1]  lea rdx,[rip+d2]  lea r8,[rip+d3]  call rel32)

            int peOffset = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(0x3C));
            ulong imageBase = 0;
            if (peOffset + 24 + 16 + 24 < pe.Length)
            {
                ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(peOffset + 24));
                imageBase = magic == 0x20B
                    ? BinaryPrimitives.ReadUInt64LittleEndian(pe.AsSpan(peOffset + 24 + 24))
                    : BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(peOffset + 24 + 28));
            }

            // Actual pattern: lea r8,[rip+d3]  lea rdx,[rip+d2]  lea rcx,[rip+d1]  jmp rel32
            // Bytes: 4C 8D 05 xx xx xx xx  48 8D 15 xx xx xx xx  48 8D 0D xx xx xx xx  E9 xx xx xx xx
            foreach (var sec in sections)
            {
                if (sec.Name != ".text" && sec.Name != "il2cpp") continue;
                int end = sec.FileOffset + sec.FileSize - 26;
                for (int i = sec.FileOffset; i < end; i++)
                {
                    // Match any ordering of 3 LEA rip-relative + JMP/CALL
                    // lea r8, [rip+d3]: 4C 8D 05
                    if (pe[i] != 0x4C || pe[i + 1] != 0x8D || pe[i + 2] != 0x05) continue;
                    // lea rdx, [rip+d2]: 48 8D 15
                    if (pe[i + 7] != 0x48 || pe[i + 8] != 0x8D || pe[i + 9] != 0x15) continue;
                    // lea rcx, [rip+d1]: 48 8D 0D
                    if (pe[i + 14] != 0x48 || pe[i + 15] != 0x8D || pe[i + 16] != 0x0D) continue;
                    // jmp or call rel32
                    if (pe[i + 21] != 0xE9 && pe[i + 21] != 0xE8) continue;

                    uint rva0 = (uint)(i - sec.FileOffset + sec.VirtualAddress);
                    int dRcx = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(i + 17)); // lea rcx disp
                    int dRdx = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(i + 10)); // lea rdx disp

                    ulong codeReg = imageBase + rva0 + 21 + (ulong)(long)dRcx;   // rcx = CodeRegistration
                    ulong metaReg = imageBase + rva0 + 14 + (ulong)(long)dRdx;   // rdx = MetadataRegistration

                    if (codeReg > imageBase + 0x1000 && metaReg > imageBase + 0x1000)
                        return (codeReg, metaReg);
                }
            }
            return (0, 0);
        }

        #endregion

        #region Section Params Extraction

        private record struct SectionExtracted(int OffField, int SizeField, int Base);

        private static List<SectionExtracted> ExtractSectionParams(byte[] pe, int funcStart, int funcEnd, int expectedCount)
        {
            // Extract MOVSXD patterns: 48 63 xx xx xx xx xx (movsxd reg, [reg+disp32])
            // and signed ADD/LEA immediates near memcpy calls
            // This is heuristic-based and may need refinement per version

            var movsxdOffsets = new List<int>();
            var addImmediates = new List<int>();

            for (int i = funcStart; i < funcEnd - 7; i++)
            {
                // MOVSXD r64, [reg+disp32]: 48 63 xx (with ModRM indicating [reg+disp32])
                if ((pe[i] == 0x48 || pe[i] == 0x4C || pe[i] == 0x49 || pe[i] == 0x4D) && pe[i + 1] == 0x63)
                {
                    byte modrm = pe[i + 2];
                    int mod = (modrm >> 6) & 3;
                    if (mod == 2) // [reg+disp32]
                    {
                        int disp = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(i + 3));
                        if (disp > 0 && disp < 2000)
                            movsxdOffsets.Add(disp);
                    }
                }

                // ADD reg, imm32 signed: 81 C0-C7 or 48 81 xx xx xx xx xx
                if (pe[i] == 0x48 && pe[i + 1] == 0x81)
                {
                    byte modrm = pe[i + 2];
                    int regop = (modrm >> 3) & 7;
                    if (regop == 0) // ADD
                    {
                        int imm = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(i + 3));
                        if (Math.Abs(imm) > 100 && Math.Abs(imm) < 50000)
                            addImmediates.Add(imm);
                    }
                }
            }

            // Heuristic: pair movsxd offsets with add immediates to form section params
            // The pattern in the init function is: for each section,
            //   movsxd size from TOC[size_field]
            //   movsxd offset from TOC[offset_field]
            //   add BASE to computed address
            // We expect pairs of movsxd offsets followed by an add immediate

            if (movsxdOffsets.Count < expectedCount * 2 || addImmediates.Count < expectedCount)
                return null;

            var result = new List<SectionExtracted>();
            for (int i = 0; i < expectedCount && i * 2 + 1 < movsxdOffsets.Count && i < addImmediates.Count; i++)
            {
                result.Add(new SectionExtracted(
                    OffField: movsxdOffsets[i * 2],
                    SizeField: movsxdOffsets[i * 2 + 1],
                    Base: addImmediates[i]
                ));
            }

            return result;
        }

        #endregion
    }
}
