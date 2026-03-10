# OlyDecrypter

> **XOR string solver for obfuscated .NET assemblies**
>
> Recovers plaintext strings hidden behind char-array XOR obfuscation (ConfuserEx-style and similar protectors), patches them back into the binary as plain `ldstr` instructions, and exports every finding to JSON.

---

## Features

| Capability | Details |
|---|---|
| **Static IL scan** | Walks every CIL method body with [AsmResolver](https://github.com/Washi1337/AsmResolver), detects `newarr char` + per-element XOR patterns (Variant A & B) |
| **FieldRva decoding** | Resolves operands backed by static PE data (`ldsflda` → `ldind.u1`) entirely at parse time |
| **Dynamic resolver** | Compiles and injects a `.NET Startup Hook` into the target process on-the-fly; captures strings at runtime via a named pipe |
| **Binary patcher** | Rewrites the assembly, replacing each XOR block with a single `ldstr` instruction |
| **JSON export** | Saves all findings (method, IL offset, per-char operands, resolved value) to `xor_results.json` |
| **Rich terminal UI** | Powered by [Spectre.Console](https://spectreconsole.net/) — spinner progress, colour-coded tables, interactive prompts |

---

## How it works

```
Target .exe / .dll
       │
       ▼
 ┌─────────────────┐
 │  Phase 1        │  ILXorScanner — walks CIL, finds all newarr-char / XOR blocks
 │  Static Scan    │  resolves literals & FieldRva bytes without executing the target
 └────────┬────────┘
          │ unresolved patterns?
          ▼
 ┌─────────────────┐
 │  Phase 2        │  RuntimeHookResolver — compiles a StartupHook DLL on the fly,
 │  Dynamic Hook   │  launches the target with DOTNET_STARTUP_HOOKS, captures strings
 └────────┬────────┘  over a named pipe (OlyDecrypterPipe)
          │
          ▼
 ┌─────────────────┐
 │  Phase 3        │  XorPatcher — rewrites the assembly:
 │  Patcher        │  ldc.i4 N / newarr char / … / newobj String  →  ldstr "plaintext"
 └─────────────────┘
          │
          └─► <original_name>_patched.exe / .dll
              xor_results.json
```

---

## Requirements

| Requirement | Version |
|---|---|
| .NET SDK | **8.0** or later |
| Windows / Linux / macOS | any platform supported by .NET 8 |
| `dotnet` in PATH | required by the dynamic resolver to compile the hook payload |

---

## Installation

```bash
git clone https://github.com/Ektor-Hex/OlyDecrypter.git
cd OlyDecrypter
dotnet build -c Release
```

The compiled binary will be at `bin/Release/net8.0/OlyDecrypter.exe` (Windows) or `OlyDecrypter` (Linux/macOS).

---

## Usage

### Interactive mode

Run without arguments and follow the prompts:

```
OlyDecrypter
```

You will be asked for:
1. Path to the target `.exe` or `.dll`
2. Whether to run the dynamic resolver (launches the target process)
3. Whether to enable verbose IL trace output

### CLI mode

```
OlyDecrypter <path-to-assembly> [--static-only] [--verbose]
```

| Flag | Description |
|---|---|
| `--static-only` | Skip the dynamic resolver (no process launch) |
| `--verbose` | Print detailed IL trace for each finding |

**Examples:**

```bash
# Full pipeline with dynamic resolver
OlyDecrypter "C:\Targets\Obfuscated.exe"

# Static analysis only, no process launch
OlyDecrypter "C:\Targets\Obfuscated.dll" --static-only

# Static + verbose output
OlyDecrypter "C:\Targets\Obfuscated.exe" --static-only --verbose
```

---

## Output

### Terminal report

After scanning, a summary table and a per-finding table are printed:

```
╭──────────────────────────────────┬───────╮
│ Metric                           │ Count │
├──────────────────────────────────┼───────┤
│ XOR patterns found               │    47 │
│ Fully resolved (static)          │    39 │
│ Needs runtime                    │     8 │
│ Dynamic captures                 │     6 │
╰──────────────────────────────────┴───────╯

╭─────────────────────────────┬────────┬───────┬─────────┬─────────────────────────────────╮
│ Method                      │ Offset │ Chars │ Status  │ Resolved String                 │
├─────────────────────────────┼────────┼───────┼─────────┼─────────────────────────────────┤
│ MyApp.Foo::Bar()            │ 0x0042 │    12 │ Static  │ "Hello, World!"                 │
│ MyApp.Baz::Init()           │ 0x00A1 │    20 │ Dynamic │ "registry_key_name"             │
╰─────────────────────────────┴────────┴───────┴─────────┴─────────────────────────────────╯
```

### `xor_results.json`

Every finding is written to `xor_results.json` in the working directory:

```json
[
  {
    "MethodFullName": "MyApp.Foo::Bar()",
    "ILOffset": 66,
    "CalledMember": "System.String::.ctor(System.Char[])",
    "StaticPartial": "Hello, World!",
    "IsFullyResolved": true,
    "DynamicResult": null,
    "Pairs": [
      { "Index": 0, "Type": "Literal", "Char": "H", "RawExpression": "0x48 ^ 0x00" },
      ...
    ]
  }
]
```

### Patched binary

When you confirm the patch step, a new file is written next to the original:

```
Obfuscated_patched.exe
```

All resolved XOR blocks are replaced with bare `ldstr` instructions. Unresolved blocks are left untouched.

---

## Supported obfuscation patterns

### Variant A — dup-per-element (classic)
```cil
ldc.i4  N
newarr  [System.Runtime]System.Char
dup
ldc.i4  0
ldc.i4  0x58
ldc.i4  0x19
xor
stelem.i2
; … repeated N times …
newobj  System.String::.ctor(System.Char[])
```

### Variant B — stloc/ldloc (ConfuserEx-style)
```cil
ldc.i4  N
newarr  [System.Runtime]System.Char
stloc   V_3
ldloc   V_3
ldc.i4  0
ldc.i4  0x41
ldc.i4  0x01
xor
stelem.i2
; … repeated N times …
newobj  System.String::.ctor(System.Char[])
```

Both variants are detected automatically. Value operands backed by `FieldRva` static PE data are also resolved at parse time when the bytes are available in the PE image.

---

## Project structure

```
OlyDecrypter/
├── Program.cs                   # Entry point — CLI / interactive prompts, pipeline
├── XorStringSolver.csproj       # .NET 8 project file
│
├── StaticAnalyzer/
│   └── ILXorScanner.cs          # CIL walker — detects and resolves XOR patterns
│
├── DynamicResolver/
│   └── RuntimeHookResolver.cs   # Compiles + injects startup hook, reads named pipe
│
├── Core/
│   ├── XorPatcher.cs            # Rewrites the assembly with ldstr replacements
│   └── ReportBuilder.cs         # Spectre.Console tables + JSON export
│
└── Models/
    └── XorFinding.cs            # XorStringFinding, XorPair, XorOperandType records
```

---

## Dependencies

| Package | Version | Purpose |
|---|---|---|
| [AsmResolver.DotNet](https://github.com/Washi1337/AsmResolver) | 5.5.1 | CIL parsing, FieldRva reading, assembly rewriting |
| [AsmResolver.PE](https://github.com/Washi1337/AsmResolver) | 5.5.1 | PE-level data segment access |
| [Spectre.Console](https://spectreconsole.net/) | 0.49.1 | Terminal UI, spinners, tables, prompts |

---

## License

This project is released for educational and research purposes. Use responsibly and only on assemblies you own or have explicit permission to analyse.
