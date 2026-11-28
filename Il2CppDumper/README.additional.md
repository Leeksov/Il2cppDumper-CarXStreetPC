# Il2CppDumper

[![Build status](https://ci.appveyor.com/api/projects/status/anhqw33vcpmp8ofa?svg=true)](https://ci.appveyor.com/project/Perfare/il2cppdumper/branch/master/artifacts)

Reverse engineering Unity IL2CPP.

## Features

* Restores DLL files (without method bodies), which can be used to extract `MonoBehaviour` and `MonoScript`.
* Supports ELF, ELF64, Mach-O, PE, NSO, and WASM formats.
* Supports Unity 5.3 through 2022.2.
* Generates IDA and Ghidra scripts to help analyze IL2CPP files.
* Generates a structure header file.
* Supports memory-dumped `libil2cpp.so` files to bypass protection.
* Supports bypassing simple PE protection.

## Usage

Run `Il2CppDumper.exe`, select the IL2CPP executable and `global-metadata.dat`, and enter the requested information. The program writes its output files to the current working directory.

### Command line

```
Il2CppDumper.exe <executable-file> <global-metadata> <output-directory>
```

### Output files

#### DummyDll

A folder containing all restored DLL files. Use [dnSpy](https://github.com/0xd4d/dnSpy), [ILSpy](https://github.com/icsharpcode/ILSpy), or another .NET decompiler to inspect them. They can also be used to extract Unity `MonoBehaviour` and `MonoScript` data for tools such as [UtinyRipper](https://github.com/mafaca/UtinyRipper) or [UABE](https://7daystodie.com/forums/showthread.php?22675-Unity-Assets-Bundle-Extractor).

#### ida.py

Script for IDA.

#### ida_with_struct.py

Script for IDA that reads `il2cpp.h` and applies its structure information.

#### il2cpp.h

Header file containing structures.

#### ghidra.py

Script for Ghidra.

#### Il2CppBinaryNinja

Plugin for Binary Ninja.

#### ghidra_wasm.py

Script for Ghidra used with [ghidra-wasm-plugin](https://github.com/nneonneo/ghidra-wasm-plugin).

#### script.json

Data used by the IDA and Ghidra scripts.

#### stringliteral.json

Contains all `stringLiteral` information.

### About config.json

* `DumpMethod`, `DumpField`, `DumpProperty`, `DumpAttribute`, `DumpFieldOffset`, `DumpMethodOffset`, `DumpTypeDefIndex`
  * Control whether the corresponding content appears in `dump.cs`.
* `GenerateDummyDll`, `GenerateScript`
  * Control whether those outputs are generated.
* `DummyDllAddToken`
  * Controls whether tokens are added to DummyDll.
* `RequireAnyKey`
  * Controls whether a key press is required before the program exits.
* `ForceIl2CppVersion`, `ForceVersion`
  * When `ForceIl2CppVersion` is `true`, the executable is read using the version specified by `ForceVersion` (metadata still uses its header version). This may be needed for some older IL2CPP versions; for example, an Android version 20 file may require `ForceVersion` 16.
* `ForceDump`
  * Forces the file to be treated as a dump.
* `NoRedirectedPointer`
  * Treats pointers in the dumped file as not redirected; this should be `true` for dumps from some devices.

## FAQ

#### `ERROR: Metadata file supplied is not valid metadata file.`

The `global-metadata.dat` file is encrypted. Seek help with decryption in a relevant reverse-engineering forum rather than opening an issue here.

If the file is `libil2cpp.so` and you have a rooted Android device, you can also try [Zygisk-Il2CppDumper](https://github.com/Perfare/Zygisk-Il2CppDumper), which can work around encrypted `global-metadata.dat` files.

#### `ERROR: Can't use auto mode to process file, try manual mode.`

On PC, the executable is `GameAssembly.dll` or `*Assembly.dll`. You can open an issue and upload the files so the maintainer can investigate.

#### `ERROR: This file may be protected.`

Il2CppDumper detected protection on the executable. Dump `libil2cpp.so` from game memory using `GameGuardian`, then load it into Il2CppDumper and follow the prompts. This works around many protections.

If you have a rooted Android device, you can also try [Zygisk-Il2CppDumper](https://github.com/Perfare/Zygisk-Il2CppDumper), which works around nearly all such protections.

## Acknowledgments

- Jumboperson — [Il2CppDumper](https://github.com/Jumboperson/Il2CppDumper)
