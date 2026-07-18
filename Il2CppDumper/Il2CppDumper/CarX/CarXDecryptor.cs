using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Il2CppDumper.CarX
{
    public static class CarXDecryptor
    {
        private const uint MetadataMagic = 0xFAB11BAF;
        private const int MetadataVersion = 31;

        // V1 (XXTEA) constants
        private const string V1Key = "25afcedb240984a0";
        private const int V1TocEncryptedSize = 632;
        private const int V1Base = 484;

        public static byte[] TryDecrypt(byte[] metadata, byte[] il2cppBinary)
        {
            if (metadata.Length >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(metadata) == MetadataMagic)
                return metadata;

            Console.WriteLine("[CarX] Encrypted metadata detected, attempting decryption...");

            var v1Result = TryDecryptV1(metadata);
            if (v1Result != null)
            {
                Console.WriteLine("[CarX] V1 (XXTEA) decryption successful.");
                return v1Result;
            }

            Console.WriteLine("[CarX] V1 failed, trying V2 (xorshift64+sbox)...");
            var v2Result = TryDecryptV2(metadata, il2cppBinary, il2cppBinary);
            if (v2Result != null)
            {
                Console.WriteLine("[CarX] V2 decryption successful.");
                return v2Result;
            }

            throw new InvalidDataException("[CarX] Failed to decrypt metadata — neither V1 nor V2 format matched.");
        }

        #region V1 (XXTEA)

        private static byte[] TryDecryptV1(byte[] metadata)
        {
            if (metadata.Length < 636) return null;

            try
            {
                var encToc = metadata.AsSpan(4, V1TocEncryptedSize);
                var decToc = XxteaCipher.Decrypt(encToc, V1Key, 0, 627, 0x27, 9, 0x59, 5);

                uint lastDword = BinaryPrimitives.ReadUInt32LittleEndian(decToc.AsSpan(628));
                if (lastDword < 625 || lastDword > 628) return null;

                Console.WriteLine($"[CarX] V1 TOC validation OK (last DWORD = {lastDword})");
                return BuildV1Output(metadata, decToc);
            }
            catch { return null; }
        }

        // V1 section definitions: (name, tocOff, sizeSpec, stride)
        // sizeSpec: int > 1000 = literal size, int >= 0 = TOC byte offset for size, -1 = unknown
        private static readonly (string name, int tocOff, int sizeSpec, int stride)[] V1Sections =
        {
            ("stringLiteral",              524,    40,    8),
            ("stringLiteralData",          432,   304,    1),
            ("string",                       0,   508,    1),
            ("events",                     492, 67104,   24),
            ("properties",                 468,    88,   20),
            ("methods",                    144,   536,   36),
            ("parameterDefaultValues",      -1,    -1,    0),
            ("fieldDefaultValues",          -1,    -1,    0),
            ("fieldAndParameterDefaultValueData", -1, -1, 0),
            ("fieldMarshaledSizes",         -1,    -1,    0),
            ("parameters",                 360,   320,   12),
            ("fields",                     308, 1546776, 12),
            ("genericParameters",           20,    -1,   16),
            ("genericParameterConstraints", 168, 14384,   4),
            ("genericContainers",           68, 84800,  16),
            ("nestedTypes",                460, 42980,    4),
            ("interfaces",                 484, 61552,    4),
            ("vtableMethods",               28,    -1,    8),
            ("interfaceOffsets",           248, 90084,   12),
            ("typeDefinitions",            156,   384,   88),
            ("images",                      96,   396,   40),
            ("assemblies",                 596, 10688,   64),
            ("fieldRefs",                   -1,    -1,    4),
            ("referencedAssemblies",        -1,    -1,    0),
            ("attributeData",              -1,    -1,    0),
            ("attributeDataRange",         -1,    -1,    0),
            ("unresolvedVirtualCallParameterTypes",  -1, -1, 0),
            ("unresolvedVirtualCallParameterRanges", -1, -1, 0),
            ("windowsRuntimeTypeNames",    -1,    -1,    0),
            ("windowsRuntimeStrings",      -1,    -1,    0),
            ("exportedTypeDefinitions",     76,    -1,    4),
        };

        private static byte[] BuildV1Output(byte[] raw, byte[] toc)
        {
            int headerSize = 8 + V1Sections.Length * 8;
            var body = new byte[raw.Length - V1Base];
            Array.Copy(raw, V1Base, body, 0, body.Length);

            // XOR decode string sections
            int strOff = (int)TocU32(toc, 432);
            int strSz = (int)TocU32(toc, 304);
            for (int i = 0; i < strSz && strOff + i < body.Length; i++)
                body[strOff + i] ^= (byte)((13 - i) & 0xFF);

            int sldOff = (int)TocU32(toc, 0);
            int sldSz = (int)TocU32(toc, 508);
            for (int i = 0; i < sldSz && sldOff + i < body.Length; i++)
                body[sldOff + i] ^= (byte)((i + 95) & 0xFF);

            // Build sorted offset table for auto-sizing
            var allOffsets = new SortedSet<uint>();
            for (int i = 0; i < 157; i++)
            {
                uint v = TocU32(toc, i * 4);
                if (v > 0 && V1Base + v < raw.Length) allOffsets.Add(v);
            }
            allOffsets.Add((uint)(raw.Length - V1Base));

            var output = new byte[headerSize + body.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(output, MetadataMagic);
            BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(4), MetadataVersion);

            int pos = 8;
            foreach (var (name, tocOff, sizeSpec, stride) in V1Sections)
            {
                int fileOff = 0, size = 0;
                if (tocOff >= 0)
                {
                    uint tocVal = TocU32(toc, tocOff);
                    if (tocVal > 0 && V1Base + tocVal < raw.Length)
                        fileOff = headerSize + (int)tocVal;
                }

                if (sizeSpec > 1000) size = sizeSpec;
                else if (sizeSpec >= 0) size = (int)TocU32(toc, sizeSpec);
                else if (tocOff >= 0)
                {
                    uint tocVal = TocU32(toc, tocOff);
                    if (tocVal > 0)
                    {
                        uint next = allOffsets.FirstOrDefault(x => x > tocVal);
                        if (next > tocVal) size = (int)(next - tocVal);
                        if (stride > 1 && size > 0) size = (size / stride) * stride;
                    }
                }

                BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(pos), fileOff);
                BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(pos + 4), size);
                pos += 8;
            }

            Array.Copy(body, 0, output, headerSize, body.Length);
            return output;
        }

        #endregion

        #region V2 (xorshift64 + S-box)

        private static byte[] TryDecryptV2(byte[] metadata, byte[] il2cppBinary, byte[] peBytes)
        {
            var extractedPrms = CarXParamExtractor.Extract(il2cppBinary);
            var prms = GetHardcodedV2Params();
            if (extractedPrms != null && extractedPrms.Sbox != null)
            {
                Console.WriteLine($"[CarX] Auto-extracted: TOC={extractedPrms.TocSize}B, {extractedPrms.Sections.Length} seeds");
                // Use extracted S-box and seeds, keep hardcoded section params as fallback
                prms.TocSize = extractedPrms.TocSize;
                prms.TocSeed = extractedPrms.TocSeed;
                prms.Sbox = extractedPrms.Sbox;
                for (int i = 0; i < Math.Min(extractedPrms.Sections.Length, prms.Sections.Length); i++)
                    prms.Sections[i].Seed = extractedPrms.Sections[i].Seed;
                Console.WriteLine($"[CarX] TOC seed: 0x{prms.TocSeed:X16}");
                for (int i = 0; i < prms.Sections.Length; i++)
                    Console.WriteLine($"[CarX]   Sec {i} seed: 0x{prms.Sections[i].Seed:X16}");
            }
            else
            {
                Console.WriteLine("[CarX] Auto-extraction failed, using fully hardcoded V2 params.");
            }

            if (metadata.Length < prms.TocSize) return null;

            // Step 1: Decrypt TOC in-place copy
            var toc = metadata.AsSpan(0, prms.TocSize).ToArray();
            XorShiftSboxCipher.Decrypt(toc, prms.TocSeed, prms.Sbox);
            Console.WriteLine($"[CarX] TOC decrypted ({prms.TocSize} bytes, {prms.TocSize / 4} DWORDs)");

            // Step 2: Decrypt all encrypted sections in a file copy
            var fileData = (byte[])metadata.Clone();
            Array.Copy(toc, 0, fileData, 0, toc.Length); // write decrypted TOC back

            for (int i = 0; i < prms.Sections.Length; i++)
            {
                var sec = prms.Sections[i];
                if (sec.TocOffsetField <= 0 || sec.TocSizeField <= 0) continue;
                if (sec.TocOffsetField + 4 > toc.Length || sec.TocSizeField + 4 > toc.Length) continue;

                int secOffset = BinaryPrimitives.ReadInt32LittleEndian(toc.AsSpan(sec.TocOffsetField));
                int secSize = BinaryPrimitives.ReadInt32LittleEndian(toc.AsSpan(sec.TocSizeField));
                if (secSize <= 0) continue;

                int filePos = secOffset + sec.BaseOffset;
                if (filePos < 0 || filePos + secSize > fileData.Length)
                {
                    Console.WriteLine($"[CarX]   Section {i}: SKIP (OOB: pos={filePos}, size={secSize})");
                    continue;
                }

                XorShiftSboxCipher.Decrypt(fileData.AsSpan(filePos, secSize), sec.Seed, prms.Sbox);
                Console.WriteLine($"[CarX]   Section {i}: decrypted {secSize:N0} bytes @ {filePos:N0}");
            }

            // Step 3: Save decrypted raw file for diagnostics
            try
            {
                File.WriteAllBytes("global-metadata-v2-decrypted.bin", fileData);
                Console.WriteLine("[CarX] Saved decrypted raw data to global-metadata-v2-decrypted.bin");
            }
            catch { /* non-fatal */ }

            // Step 4: Get typesCount from MetadataRegistration for decompression widths
            int typesCount = 0;
            var (_, metaRegAddr) = CarXParamExtractor.FindRegistrations(peBytes);
            if (metaRegAddr != 0)
            {
                var peSections = CarXParamExtractor.GetPeSections(peBytes);
                int metaRegFileOff = CarXParamExtractor.RvaToFileOffset(peSections, peBytes, metaRegAddr);
                if (metaRegFileOff > 0 && metaRegFileOff + 52 <= peBytes.Length)
                    typesCount = BinaryPrimitives.ReadInt32LittleEndian(peBytes.AsSpan(metaRegFileOff + 48));
                Console.WriteLine($"[CarX] MetadataRegistration.typesCount = {typesCount}");
            }

            // Step 5: Build standard output with section mapping
            return BuildV2Output(fileData, toc, prms, typesCount);
        }

        private static byte[] BuildV2Output(byte[] fileData, byte[] toc, CarXEncryptionParams prms, int typesCount = 0)
        {
            // Complete V2 TOC mapping from IDA accessor analysis
            // Each file-direct section: file_pos = TOC[offsetField] + base
            // Compressed sections have stride = TOC[totalBytesField] / TOC[countField]

            int headerSize = 8 + 31 * 8; // 256 bytes

            // Helper: compute file position and size for a section in fileData
            int FileSec(int tocOffField, int baseOff, int tocSzField)
            {
                int off = ReadTocI32(toc, tocOffField);
                int fp = off + baseOff;
                int sz = ReadTocI32(toc, tocSzField);
                if (fp >= 0 && sz > 0 && fp + sz <= fileData.Length)
                    return headerSize + fp;
                return 0;
            }
            int SecSz(int tocSzField) => Math.Max(0, ReadTocI32(toc, tocSzField));

            // Compute sizes for file-direct (non-encrypted) sections using TOC value differences
            int FileSecSzAuto(int tocOffField, int baseOff)
            {
                int off = ReadTocI32(toc, tocOffField);
                int fp = off + baseOff;
                if (fp < 0 || fp >= fileData.Length) return 0;
                // Find next section start after fp
                int best = fileData.Length;
                for (int i = 0; i < toc.Length - 3; i += 4)
                {
                    int v = ReadTocI32(toc, i);
                    if (v + baseOff > fp && v + baseOff < best) best = v + baseOff;
                }
                return best - fp;
            }

            // Compression widths (matching the game's dword_187AC4590..459C)
            int width0 = VariableWidthDecompressor.ComputeWidth(typesCount > 0 ? typesCount : 100000);
            int width1 = VariableWidthDecompressor.ComputeWidth(ReadTocI32(toc, 1252));
            int width2 = VariableWidthDecompressor.ComputeWidth(ReadTocI32(toc, 724));
            int width3 = VariableWidthDecompressor.ComputeWidth(ReadTocI32(toc, 1360));
            Console.WriteLine($"[CarX] Compression widths: w0={width0} (types), w1={width1} (typeDefs), w2={width2} (TOC[724]), w3={width3} (params)");

            // --- Decompress typeDefinitions ---
            int tdOff = ReadTocI32(toc, 1248);
            int tdCount = ReadTocI32(toc, 1252);
            int tdTotalBytes = ReadTocI32(toc, 1256);
            int tdFilePos = tdOff + 7300;
            int tdCompStride = tdCount > 0 ? tdTotalBytes / tdCount : 0;
            Console.WriteLine($"[CarX] TypeDefs: count={tdCount}, compStride={tdCompStride}");

            byte[] decompressedTypeDefs = null;
            if (tdCount > 0 && tdCompStride > 0 && tdFilePos > 0 && tdFilePos + tdTotalBytes <= fileData.Length)
            {
                decompressedTypeDefs = DecompressTypeDefinitions(
                    fileData.AsSpan(tdFilePos, tdTotalBytes), tdCompStride, tdCount, width0, width2);
            }

            // --- Decompress images ---
            int imgOff = ReadTocI32(toc, 1512);
            int imgCount = ReadTocI32(toc, 1516);
            int imgTotalBytes = ReadTocI32(toc, 1520);
            int imgFilePos = imgOff + (-4572);
            int imgCompStride = imgCount > 0 ? imgTotalBytes / imgCount : 0;
            int imgWidth = VariableWidthDecompressor.ComputeWidth(tdCount);
            Console.WriteLine($"[CarX] Images: count={imgCount}, compStride={imgCompStride}");

            byte[] decompressedImages = null;
            if (imgCount > 0 && imgCompStride > 0 && imgFilePos > 0 && imgFilePos + imgTotalBytes <= fileData.Length)
            {
                decompressedImages = DecompressImages(
                    fileData.AsSpan(imgFilePos, imgTotalBytes), imgCompStride, imgCount, imgWidth);
            }

            // --- Decompress events ---
            int evOff = ReadTocI32(toc, 468);
            int evCount = ReadTocI32(toc, 472);
            int evTotalBytes = ReadTocI32(toc, 476);
            int evFilePos = evOff + (-5064);
            int evCompStride = evCount > 0 ? evTotalBytes / evCount : 0;
            int evWidth = VariableWidthDecompressor.ComputeWidth(evCount);

            byte[] decompressedEvents = null;
            if (evCount > 0 && evCompStride > 0 && evFilePos > 0 && evFilePos + evTotalBytes <= fileData.Length)
            {
                decompressedEvents = DecompressEvents(
                    fileData.AsSpan(evFilePos, evTotalBytes), evCompStride, evCount, evWidth);
                Console.WriteLine($"[CarX] Events: count={evCount}, compStride={evCompStride}");
            }

            // --- Decompress fields ---
            int fldOff = ReadTocI32(toc, 456);
            int fldCount = ReadTocI32(toc, 460);
            int fldTotalBytes = ReadTocI32(toc, 464);
            int fldFilePos = fldOff + 6460;
            int fldCompStride = fldCount > 0 ? fldTotalBytes / fldCount : 0;
            int fldWidth = VariableWidthDecompressor.ComputeWidth(fldCount);

            byte[] decompressedFields = null;
            if (fldCount > 0 && fldCompStride > 0 && fldFilePos > 0 && fldFilePos + fldTotalBytes <= fileData.Length)
            {
                decompressedFields = DecompressFields(
                    fileData.AsSpan(fldFilePos, fldTotalBytes), fldCompStride, fldCount, fldWidth);
                Console.WriteLine($"[CarX] Fields: count={fldCount}, compStride={fldCompStride}");
            }

            // --- Decompress interfaceOffsets ---
            int ioOff = ReadTocI32(toc, 192);
            int ioCount = ReadTocI32(toc, 196);
            int ioTotalBytes = ReadTocI32(toc, 200);
            int ioFilePos = ioOff + 2956;
            int ioCompStride = ioCount > 0 ? ioTotalBytes / ioCount : 0;
            int ioWidth = VariableWidthDecompressor.ComputeWidth(ioCount);

            byte[] decompressedInterfaceOffsets = null;
            if (ioCount > 0 && ioCompStride > 0 && ioFilePos > 0 && ioFilePos + ioTotalBytes <= fileData.Length)
            {
                decompressedInterfaceOffsets = DecompressInterfaceOffsets(
                    fileData.AsSpan(ioFilePos, ioTotalBytes), ioCompStride, ioCount, ioWidth);
                Console.WriteLine($"[CarX] InterfaceOffsets: count={ioCount}, compStride={ioCompStride}");
            }

            // --- Decompress parameters ---
            int paramOff = ReadTocI32(toc, 1356);
            int paramCount = ReadTocI32(toc, 1360);
            int paramTotalBytes = ReadTocI32(toc, 1364);
            int paramFilePos = paramOff + 1692;
            int paramCompStride = paramCount > 0 ? paramTotalBytes / paramCount : 0;
            int paramWidth = VariableWidthDecompressor.ComputeWidth(paramCount);

            byte[] decompressedParams = null;
            if (paramCount > 0 && paramCompStride > 0 && paramFilePos > 0 && paramFilePos + paramTotalBytes <= fileData.Length)
            {
                decompressedParams = DecompressParameters(
                    fileData.AsSpan(paramFilePos, paramTotalBytes), paramCompStride, paramCount, paramWidth);
                Console.WriteLine($"[CarX] Parameters: count={paramCount}, compStride={paramCompStride}");
            }

            // --- Non-compressed file-direct sections ---
            // genericContainers: TOC[720]-1340, 16 bytes each, count = TOC[724]
            int gcFilePos = ReadTocI32(toc, 720) + (-1340);
            int gcCount = ReadTocI32(toc, 724);
            int gcSize = gcCount * 16;

            // interfaces: TOC[144]+8020, compressed int32 indices
            int ifFilePos = ReadTocI32(toc, 144) + 8020;
            int ifSize = FileSecSzAuto(144, 8020);

            // nestedTypes: TOC[96]-4572, 4 bytes each (int32)
            int ntFilePos = ReadTocI32(toc, 96) + (-4572);
            int ntSize = FileSecSzAuto(96, -4572);
            ntSize = (ntSize / 4) * 4;

            // vtableMethods: TOC[180]+2944, 4 bytes each (uint32)
            int vtFilePos = ReadTocI32(toc, 180) + 2944;
            int vtSize = FileSecSzAuto(180, 2944);
            vtSize = (vtSize / 4) * 4;

            // genericParameterConstraints: TOC[552]-6504, compressed indices
            int gpcFilePos = ReadTocI32(toc, 552) + (-6504);
            int gpcSize = FileSecSzAuto(552, -6504);

            // stringLiteral: TOC[804]+2148, 8 bytes each
            int slFilePos = ReadTocI32(toc, 804) + 2148;
            int slSize = FileSecSzAuto(804, 2148);
            slSize = (slSize / 8) * 8;

            // stringLiteralData: TOC[912]+1224, raw blob
            int sldFilePos = ReadTocI32(toc, 912) + 1224;
            int sldSize = FileSecSzAuto(912, 1224);

            // Assemble output: header + fileData + decompressed appendixes
            var extraData = new List<byte>();
            int appendBase = fileData.Length;

            int AddExtra(byte[] data)
            {
                if (data == null) return 0;
                int off = headerSize + appendBase + extraData.Count;
                extraData.AddRange(data);
                return off;
            }

            int tdOutOff = AddExtra(decompressedTypeDefs);
            int imgOutOff = AddExtra(decompressedImages);
            int evOutOff = AddExtra(decompressedEvents);
            int fldOutOff = AddExtra(decompressedFields);
            int ioOutOff = AddExtra(decompressedInterfaceOffsets);
            int paramOutOff = AddExtra(decompressedParams);

            // Map to standard header (31 section pairs)
            // Order matches Il2CppGlobalMetadataHeader field order in MetadataClass.cs
            var sections = new (int offset, int size)[31];

            int InFile(int pos, int sz) => (pos >= 0 && sz > 0 && pos + sz <= fileData.Length) ? headerSize + pos : 0;

            sections[0]  = (InFile(slFilePos, slSize), slSize);                          // stringLiteral
            sections[1]  = (InFile(sldFilePos, sldSize), sldSize);                       // stringLiteralData
            sections[2]  = (FileSec(420, 4732, 428), SecSz(428));                         // string (encrypted sec6)
            sections[3]  = (evOutOff, decompressedEvents?.Length ?? 0);                   // events (decompressed)
            sections[4]  = (FileSec(816, 4072, 824), SecSz(824));                            // properties (encrypted sec0, 33k entries stride 20, token 0x17)

            // Methods: encrypted sec3, 201k entries stride 32, need decompression to stride 36
            // Compressed: name(4)+declType(2,w1)+retType(4)+retParamToken(4)+paramStart(4)+genContIdx(2,w2)+token(4)+flags(2)+iflags(2)+slot(2)+paramCount(2) = 32
            int mOff = ReadTocI32(toc, 1308);
            int mCount = ReadTocI32(toc, 1312);
            int mTotalBytes = ReadTocI32(toc, 1316);
            int mFilePos = mOff + 7164;
            int mCompStride = mCount > 0 ? mTotalBytes / mCount : 0;

            byte[] decompressedMethods = null;
            if (mCount > 0 && mCompStride > 0 && mFilePos > 0 && mFilePos + mTotalBytes <= fileData.Length)
            {
                decompressedMethods = DecompressMethods(
                    fileData.AsSpan(mFilePos, mTotalBytes), mCompStride, mCount, width1, width2);
                Console.WriteLine($"[CarX] Methods: {mCount} entries, stride {mCompStride}→36, decompressed {decompressedMethods.Length:N0} bytes");
            }

            int mOutOff = AddExtra(decompressedMethods);
            sections[5]  = (mOutOff, decompressedMethods?.Length ?? 0);                   // methods (decompressed from 32→36)
            sections[6]  = (0, 0);                                                        // parameterDefaultValues
            sections[7]  = (0, 0);                                                        // fieldDefaultValues
            sections[8]  = (0, 0);                                                        // fieldAndParameterDefaultValueData
            sections[9]  = (0, 0);                                                        // fieldMarshaledSizes
            sections[10] = (paramOutOff, decompressedParams?.Length ?? 0);                // parameters (decompressed)
            sections[11] = (FileSec(936, 7036, 944), SecSz(944));                          // fields (encrypted sec1, 135k entries stride 12)
            // genericParameters: TOC[468]-1340, compressed stride 14, count = TOC[472]
            int gpOff = ReadTocI32(toc, 468);
            int gpCount = ReadTocI32(toc, 472);
            int gpTotalBytes = ReadTocI32(toc, 476);
            int gpFilePos = gpOff + (-1340);
            int gpCompStride = gpCount > 0 ? gpTotalBytes / gpCount : 0;

            byte[] decompressedGenericParams = null;
            if (gpCount > 0 && gpCompStride > 0 && gpFilePos > 0 && gpFilePos + gpTotalBytes <= fileData.Length)
            {
                decompressedGenericParams = DecompressGenericParameters(
                    fileData.AsSpan(gpFilePos, gpTotalBytes), gpCompStride, gpCount, width2);
                Console.WriteLine($"[CarX] GenericParams: {gpCount} entries, stride {gpCompStride}→16");
            }
            int gpOutOff = AddExtra(decompressedGenericParams);
            sections[12] = (gpOutOff, decompressedGenericParams?.Length ?? 0);              // genericParameters (decompressed)
            sections[13] = (InFile(gpcFilePos, gpcSize), gpcSize);                        // genericParameterConstraints
            sections[14] = (InFile(gcFilePos, gcSize), gcSize);                           // genericContainers (same 16-byte section)
            sections[15] = (InFile(ntFilePos, ntSize), ntSize);                           // nestedTypes
            sections[16] = (InFile(ifFilePos, ifSize), ifSize);                           // interfaces
            sections[17] = (InFile(vtFilePos, vtSize), vtSize);                           // vtableMethods
            sections[18] = (ioOutOff, decompressedInterfaceOffsets?.Length ?? 0);          // interfaceOffsets (decompressed)
            sections[19] = (tdOutOff, decompressedTypeDefs?.Length ?? 0);                 // typeDefinitions (decompressed)
            sections[20] = (imgOutOff, decompressedImages?.Length ?? 0);                  // images (decompressed)
            sections[21] = (FileSec(1272, -1800, 1280), SecSz(1280));                     // assemblies (encrypted sec7)
            sections[22] = (0, 0);                                                        // fieldRefs
            sections[23] = (0, 0);                                                        // referencedAssemblies
            sections[24] = (0, 0);                                                        // attributeData
            sections[25] = (0, 0);                                                        // attributeDataRange
            sections[26] = (0, 0);                                                        // unresolvedVirtualCallParameterTypes
            sections[27] = (0, 0);                                                        // unresolvedVirtualCallParameterRanges
            sections[28] = (0, 0);                                                        // windowsRuntimeTypeNames
            sections[29] = (0, 0);                                                        // windowsRuntimeStrings
            sections[30] = (0, 0);                                                        // exportedTypeDefinitions

            // Build output
            var output = new byte[headerSize + fileData.Length + extraData.Count];
            BinaryPrimitives.WriteUInt32LittleEndian(output, MetadataMagic);
            BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(4), MetadataVersion);

            for (int i = 0; i < 31; i++)
            {
                BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(8 + i * 8), sections[i].offset);
                BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(8 + i * 8 + 4), sections[i].size);
            }

            Array.Copy(fileData, 0, output, headerSize, fileData.Length);
            if (extraData.Count > 0)
                extraData.CopyTo(0, output, headerSize + fileData.Length, extraData.Count);

            // Print section summary
            string[] sectionNames = {
                "stringLiteral", "stringLiteralData", "string", "events", "properties",
                "methods", "paramDefaultValues", "fieldDefaultValues", "fieldAndParamDefaultData",
                "fieldMarshaledSizes", "parameters", "fields", "genericParameters",
                "genericParamConstraints", "genericContainers", "nestedTypes", "interfaces",
                "vtableMethods", "interfaceOffsets", "typeDefinitions", "images", "assemblies",
                "fieldRefs", "referencedAssemblies", "attributeData", "attributeDataRange",
                "unresolvedVCallParamTypes", "unresolvedVCallParamRanges",
                "windowsRuntimeTypeNames", "windowsRuntimeStrings", "exportedTypeDefinitions"
            };
            Console.WriteLine("\n[CarX] V2 section mapping:");
            int mapped = 0;
            for (int i = 0; i < 31; i++)
            {
                var (off, sz) = sections[i];
                if (off != 0) { mapped++; Console.WriteLine($"  {sectionNames[i],-40} offset={off:N0}, size={sz:N0}"); }
            }
            Console.WriteLine($"  ({mapped}/31 sections mapped)\n");

            return output;
        }

        #endregion

        #region V2 Decompression

        private static byte[] DecompressTypeDefinitions(ReadOnlySpan<byte> data, int compStride, int count, int width0, int width2)
        {
            // From sub_1808912B0 full decompilation:
            // Output: 84 bytes (21 int32 fields at output offsets 0..83)
            //   out[0]  = src DWORD                     nameIndex
            //   out[4]  = src DWORD                     namespaceIndex
            //   out[8]  = compressed(w0)                byvalTypeIndex
            //   out[12] = compressed(w0)                declaringTypeIndex
            //   out[16] = compressed(w0)                parentIndex
            //   out[20] = compressed(w2)                elementTypeIndex  (written LAST in original)
            //   out[24..56] = 9 src DWORDs              genContainerIdx, flags, fieldStart, methodStart, etc.
            //   out[60..74] = 8 src uint16s             method_count..interface_offsets_count
            //   out[76..83] = 2 src DWORDs              bitfield, bitfield2

            // Standard v31 Il2CppTypeDefinition = 88 bytes (16 int32 + 8 uint16 + bitfield + token)
            // Game's struct has only 15 int32 + 8 uint16 + 2 bitfields = 84 bytes (no token, missing 1 int32)
            // We output 88 bytes, inserting a dummy -1 for the missing interfaceOffsetsStart field
            int outStride = 88;
            var output = new byte[count * outStride];

            for (int i = 0; i < count; i++)
            {
                int s = i * compStride, d = i * outStride;
                if (s + compStride > data.Length) break;
                var src = data.Slice(s, compStride);
                int sp = 0;
                int dp = 0;

                // Game field order (from sub_1808912B0):
                //   name, ns, byval(w0), decl(w0), parent(w0),
                //   genericContainerIndex(w2),  <-- swapped with elemType!
                //   elemType, flags, fieldStart, methodStart, eventStart, propertyStart,
                //   nestedTypesStart, interfacesStart, vtableStart,
                //   8×uint16, bitfield, bitfield2
                //
                // Standard order (Il2CppDumper expects):
                //   name, ns, byval, decl, parent,
                //   elementTypeIndex,  <-- swapped
                //   genericContainerIndex,
                //   flags, ..., vtableStart, interfaceOffsetsStart(missing in game),
                //   8×uint16, bitfield, token

                // Read game order
                int nameIdx = ReadI32(src, sp); sp += 4;
                int nsIdx = ReadI32(src, sp); sp += 4;
                int byvalType = VariableWidthDecompressor.ReadCompressed(src, sp, width0); sp += width0;
                int declType = VariableWidthDecompressor.ReadCompressed(src, sp, width0); sp += width0;
                int parentIdx = VariableWidthDecompressor.ReadCompressed(src, sp, width0); sp += width0;
                int genContainerIdx = VariableWidthDecompressor.ReadCompressed(src, sp, width2); sp += width2;

                // Write standard order: game has no elementTypeIndex field, insert dummy -1
                WriteI32(output, d + dp, nameIdx); dp += 4;
                WriteI32(output, d + dp, nsIdx); dp += 4;
                WriteI32(output, d + dp, byvalType); dp += 4;
                WriteI32(output, d + dp, declType); dp += 4;
                WriteI32(output, d + dp, parentIdx); dp += 4;
                WriteI32(output, d + dp, -1); dp += 4;             // dummy elementTypeIndex
                WriteI32(output, d + dp, genContainerIdx); dp += 4;

                // 9 DWORDs: flags, fieldStart, methodStart, eventStart, propertyStart,
                //   nestedTypesStart, interfacesStart, vtableStart, interfaceOffsetsStart
                for (int f = 0; f < 9 && sp + 4 <= compStride; f++)
                { WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; }
                // 8 uint16 counts
                for (int f = 0; f < 8 && sp + 2 <= compStride; f++)
                {
                    short v = BinaryPrimitives.ReadInt16LittleEndian(src.Slice(sp));
                    BinaryPrimitives.WriteInt16LittleEndian(output.AsSpan(d + dp), v);
                    sp += 2; dp += 2;
                }
                // bitfield + token (2 DWORDs)
                for (int f = 0; f < 2 && sp + 4 <= compStride; f++)
                { WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; }
            }

            return output;
        }

        private static byte[] DecompressGenericParameters(ReadOnlySpan<byte> data, int compStride, int count, int width2)
        {
            // GenericParameter: ownerIndex(compressed w2), nameIndex(4), constraintsStart(2), constraintsCount(2), num(2), flags(2) = 14→16
            int outStride = 16;
            var output = new byte[count * outStride];
            for (int i = 0; i < count; i++)
            {
                int s = i * compStride, d = i * outStride;
                if (s + compStride > data.Length) break;
                var src = data.Slice(s, compStride);
                int sp = 0, dp = 0;
                WriteI32(output, d + dp, VariableWidthDecompressor.ReadCompressed(src, sp, width2)); sp += width2; dp += 4;
                WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; // nameIndex
                // constraintsStart(2), constraintsCount(2), num(2), flags(2)
                for (int f = 0; f < 4 && sp + 2 <= compStride; f++)
                {
                    BinaryPrimitives.WriteInt16LittleEndian(output.AsSpan(d + dp),
                        BinaryPrimitives.ReadInt16LittleEndian(src.Slice(sp)));
                    sp += 2; dp += 2;
                }
            }
            return output;
        }

        private static byte[] DecompressMethods(ReadOnlySpan<byte> data, int compStride, int count, int width1, int width2)
        {
            // Il2CppMethodDefinition v31 = 36 bytes:
            //   nameIndex(4), declaringType(4), returnType(4), returnParameterToken(4),
            //   parameterStart(4), genericContainerIndex(4), token(4),
            //   flags(2), iflags(2), slot(2), parameterCount(2)
            // Compressed (32 bytes): declaringType(w1) + genericContainerIndex(w2), rest same
            int outStride = 36;
            var output = new byte[count * outStride];

            for (int i = 0; i < count; i++)
            {
                int s = i * compStride, d = i * outStride;
                if (s + compStride > data.Length) break;
                var src = data.Slice(s, compStride);
                int sp = 0, dp = 0;

                WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; // nameIndex
                WriteI32(output, d + dp, VariableWidthDecompressor.ReadCompressed(src, sp, width1)); sp += width1; dp += 4; // declaringType
                WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; // returnType
                WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; // returnParameterToken
                WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; // parameterStart
                WriteI32(output, d + dp, VariableWidthDecompressor.ReadCompressed(src, sp, width2)); sp += width2; dp += 4; // genericContainerIndex
                // remaining: token(4) + flags(2) + iflags(2) + slot(2) + paramCount(2) = 12 bytes
                while (sp < compStride && dp < outStride)
                {
                    if (dp + 4 <= outStride && sp + 4 <= compStride)
                    { WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; }
                    else if (dp + 2 <= outStride && sp + 2 <= compStride)
                    {
                        BinaryPrimitives.WriteInt16LittleEndian(output.AsSpan(d + dp),
                            BinaryPrimitives.ReadInt16LittleEndian(src.Slice(sp)));
                        sp += 2; dp += 2;
                    }
                    else break;
                }
            }
            return output;
        }

        private static byte[] DecompressEvents(ReadOnlySpan<byte> data, int compStride, int count, int width)
        {
            // Il2CppEventDefinition: nameIndex(4), typeIndex(4), add(4), remove(4), raise(4), token(4) = 24 bytes
            // Compressed fields: typeIndex (field 1) uses width
            int stdStride = 24;
            var output = new byte[count * stdStride];
            for (int i = 0; i < count; i++)
            {
                int s = i * compStride, d = i * stdStride;
                if (s + compStride > data.Length) break;
                var src = data.Slice(s, compStride);
                int sp = 0, dp = 0;
                WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; // nameIndex
                WriteI32(output, d + dp, VariableWidthDecompressor.ReadCompressed(src, sp, width)); sp += width; dp += 4; // typeIndex
                while (dp < stdStride && sp + 4 <= compStride)
                { WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; }
            }
            return output;
        }

        private static byte[] DecompressFields(ReadOnlySpan<byte> data, int compStride, int count, int width)
        {
            // Il2CppFieldDefinition: nameIndex(4), typeIndex(compressed), token(4) = 12 bytes standard
            // sub_180890CE0: field 0=DWORD, field 1=compressed, rest=DWORDs
            int stdStride = 12;
            var output = new byte[count * stdStride];
            for (int i = 0; i < count; i++)
            {
                int s = i * compStride, d = i * stdStride;
                if (s + compStride > data.Length) break;
                var src = data.Slice(s, compStride);
                int sp = 0, dp = 0;
                WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; // nameIndex
                WriteI32(output, d + dp, VariableWidthDecompressor.ReadCompressed(src, sp, width)); sp += width; dp += 4; // typeIndex
                while (dp < stdStride && sp + 4 <= compStride)
                { WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; }
            }
            return output;
        }

        private static byte[] DecompressInterfaceOffsets(ReadOnlySpan<byte> data, int compStride, int count, int width)
        {
            // Il2CppInterfaceOffsetPair: interfaceTypeIndex(compressed), offset(4) = 8 bytes standard (or 12 in some versions)
            // sub_180861990: returns {type_ptr, offset_int32}
            int stdStride = 8;
            var output = new byte[count * stdStride];
            for (int i = 0; i < count; i++)
            {
                int s = i * compStride, d = i * stdStride;
                if (s + compStride > data.Length) break;
                var src = data.Slice(s, compStride);
                int sp = 0, dp = 0;
                WriteI32(output, d + dp, VariableWidthDecompressor.ReadCompressed(src, sp, width)); sp += width; dp += 4; // typeIndex
                WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; // offset
            }
            return output;
        }

        private static byte[] DecompressParameters(ReadOnlySpan<byte> data, int compStride, int count, int width)
        {
            // Il2CppParameterDefinition: nameIndex(4), token(4), typeIndex(compressed) = 12 bytes standard
            // sub_1808626B0: name from string pool, token, type_ptr
            int stdStride = 12;
            var output = new byte[count * stdStride];
            for (int i = 0; i < count; i++)
            {
                int s = i * compStride, d = i * stdStride;
                if (s + compStride > data.Length) break;
                var src = data.Slice(s, compStride);
                int sp = 0, dp = 0;
                WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; // nameIndex
                WriteI32(output, d + dp, ReadI32(src, sp)); sp += 4; dp += 4; // token
                WriteI32(output, d + dp, VariableWidthDecompressor.ReadCompressed(src, sp, width)); sp += width; dp += 4; // typeIndex
            }
            return output;
        }

        private static byte[] DecompressImages(ReadOnlySpan<byte> data, int compStride, int count, int width)
        {
            // sub_180890F10 layout (10 output DWORDs = 40 bytes):
            //   [0] = DWORD - nameIndex
            //   [1] = DWORD - assemblyIndex
            //   [2] = compressed (width1) - typeStart
            //   [3] = DWORD - typeCount
            //   [4] = compressed (width1) - exportedTypeStart
            //   [5..9] = DWORDs - remaining fields

            int stdStride = 40; // standard Il2CppImageDefinition
            var output = new byte[count * stdStride];

            for (int i = 0; i < count; i++)
            {
                int srcOff = i * compStride;
                int dstOff = i * stdStride;
                if (srcOff + compStride > data.Length) break;

                var src = data.Slice(srcOff, compStride);
                int sp = 0, dp = 0;

                // [0] nameIndex
                WriteI32(output, dstOff + dp, ReadI32(src, sp)); sp += 4; dp += 4;
                // [1] assemblyIndex
                WriteI32(output, dstOff + dp, ReadI32(src, sp)); sp += 4; dp += 4;
                // [2] typeStart (compressed)
                WriteI32(output, dstOff + dp, VariableWidthDecompressor.ReadCompressed(src, sp, width)); sp += width; dp += 4;
                // [3] typeCount
                WriteI32(output, dstOff + dp, ReadI32(src, sp)); sp += 4; dp += 4;
                // [4] exportedTypeStart (compressed)
                WriteI32(output, dstOff + dp, VariableWidthDecompressor.ReadCompressed(src, sp, width)); sp += width; dp += 4;

                // Remaining DWORD fields
                while (dp < stdStride && sp + 4 <= compStride)
                {
                    WriteI32(output, dstOff + dp, ReadI32(src, sp));
                    sp += 4; dp += 4;
                }
            }

            return output;
        }

        #endregion

        #region Helpers

        private static uint TocU32(byte[] toc, int offset)
        {
            if (offset < 0 || offset + 4 > toc.Length) return 0;
            return BinaryPrimitives.ReadUInt32LittleEndian(toc.AsSpan(offset));
        }

        private static int ReadTocI32(byte[] toc, int offset)
        {
            if (offset < 0 || offset + 4 > toc.Length) return 0;
            return BinaryPrimitives.ReadInt32LittleEndian(toc.AsSpan(offset));
        }

        private static int ReadI32(ReadOnlySpan<byte> data, int offset)
        {
            if (offset + 4 > data.Length) return 0;
            return BinaryPrimitives.ReadInt32LittleEndian(data.Slice(offset));
        }

        private static void WriteI32(byte[] data, int offset, int value)
        {
            if (offset + 4 <= data.Length)
                BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(offset), value);
        }

        private static CarXEncryptionParams GetHardcodedV2Params()
        {
            return new CarXEncryptionParams
            {
                TocSize = 1524,
                TocSeed = 0x8FCBB584B8327C52,
                Sbox = new byte[]
                {
                    0x62,0xd4,0x57,0xb8,0xc3,0x24,0x43,0xdb,0x9d,0xf3,0xb2,0xbb,0xf1,0x3f,0x80,0xff,
                    0xb0,0x25,0xb1,0x0e,0x89,0x45,0xa6,0x3d,0x2d,0x77,0xd8,0xa4,0x1f,0xa0,0x93,0x60,
                    0xef,0xd7,0x35,0xdf,0xe8,0xfb,0x09,0x61,0xb3,0x96,0x73,0x44,0xe6,0xcf,0x48,0x16,
                    0x67,0x50,0x3a,0x51,0x07,0x4b,0xa8,0x19,0x6d,0x13,0xdd,0xf5,0x7c,0x30,0x4d,0xce,
                    0xd3,0x72,0x55,0x88,0x46,0x54,0xa7,0xba,0x6e,0x70,0x8d,0x05,0x31,0xfd,0x90,0xd5,
                    0x9e,0xd1,0x8a,0x5c,0x20,0x49,0x9f,0x69,0x66,0xb6,0x36,0x56,0x2c,0x83,0xd6,0xa1,
                    0x08,0x5a,0x21,0x8c,0x87,0x94,0x0d,0x40,0x5b,0x75,0xae,0x1a,0xf9,0xc0,0x04,0x8f,
                    0x00,0xde,0xda,0x32,0x2a,0xf2,0xab,0xa5,0xaa,0x6b,0x14,0xee,0x1e,0x98,0x23,0x92,
                    0xfc,0x38,0x53,0x78,0xe0,0x0c,0xeb,0x74,0x7f,0x82,0x64,0xc5,0xe7,0xbd,0x39,0x12,
                    0xc6,0x4c,0xb5,0x68,0x8e,0x7b,0xdc,0xd9,0xd2,0xb7,0x59,0x01,0x34,0xad,0x0a,0xe2,
                    0x7a,0x11,0x2e,0x85,0xbc,0x65,0xa3,0x7d,0xc1,0xd0,0x2f,0x03,0x26,0x29,0xfa,0xe9,
                    0x99,0x4e,0xb9,0xcd,0x1b,0x9b,0x3e,0x6f,0xf4,0x15,0xf8,0x95,0x02,0x84,0x2b,0x5f,
                    0x97,0xa2,0x3b,0xc7,0x5d,0x4f,0x71,0xf6,0xed,0x6c,0x37,0x81,0x3c,0x17,0x47,0x52,
                    0xe1,0xc4,0x58,0x63,0x79,0xc2,0xa9,0xaf,0x1c,0x0f,0x9a,0xbf,0x5e,0x06,0x7e,0xec,
                    0x33,0xb4,0x42,0xc8,0x9c,0xca,0x41,0x22,0xcc,0x10,0xf7,0x4a,0x28,0xf0,0xea,0xe4,
                    0x76,0x6a,0xac,0xfe,0xc9,0x18,0x86,0x91,0x1d,0xbe,0x0b,0x27,0xe3,0xcb,0x8b,0xe5,
                },
                Sections = new[]
                {
                    new CarXSectionParam { Seed = 0x335093F4C83060DD, TocOffsetField = 816, TocSizeField = 824, BaseOffset = 4072 },
                    new CarXSectionParam { Seed = 0xE685CFEE6BF034CC, TocOffsetField = 936, TocSizeField = 944, BaseOffset = 7036 },
                    new CarXSectionParam { Seed = 0xC9CCCD8E6669B33E, TocOffsetField = 1308, TocSizeField = 1316, BaseOffset = 7164 },
                    new CarXSectionParam { Seed = 0xE3395D581A1C1157, TocOffsetField = 1188, TocSizeField = 1196, BaseOffset = 5456 },
                    new CarXSectionParam { Seed = 0xDAFF81724B3A3762, TocOffsetField = 1020, TocSizeField = 1028, BaseOffset = -7292 },
                    new CarXSectionParam { Seed = 0xFB80CC56CA4521C3, TocOffsetField = 420, TocSizeField = 428, BaseOffset = 4732 },
                    new CarXSectionParam { Seed = 0xA99D5234D934B83B, TocOffsetField = 1272, TocSizeField = 1280, BaseOffset = -1800 },
                }
            };
        }

        #endregion
    }
}
