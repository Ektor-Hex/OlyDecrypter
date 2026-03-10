using AsmResolver;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.PE.DotNet.Cil;
using OlyDecrypter.Models;

namespace OlyDecrypter.StaticAnalyzer;

/// <summary>
/// Scans every method in the assembly for char[] XOR obfuscation patterns.
///
/// Supported variants after <c>newarr char</c>:
///
///   Variant A — dup-per-element (classic):
///     newarr char
///     dup / ldc.i4 index / value / xor / stelem.i2   (× N)
///
///   Variant B — stloc/ldloc (e.g. ConfuserEx-style):
///     newarr char
///     [dup]  stloc V_N
///     ldloc V_N / ldc.i4 index / value / xor / stelem.i2   (× N)
///
/// Value producers per slot:
///   • ldc.i4 literal(s) XOR'd together              → fully resolvable
///   • ldsflda <field> / [conv.i] / ldc.i4 N /
///       add / ldind.u1 / [conv.i4]                  → reads from FieldRva (static PE data)
///   • anything else                                  → runtime-only
/// </summary>
public class ILXorScanner
{
    private readonly string _assemblyPath;

    public ILXorScanner(string assemblyPath)
    {
        _assemblyPath = assemblyPath;
    }

    public List<XorStringFinding> Scan()
    {
        var findings = new List<XorStringFinding>();
        var module = ModuleDefinition.FromFile(_assemblyPath);

        foreach (var type in module.GetAllTypes())
        {
            foreach (var method in type.Methods)
            {
                if (!method.HasMethodBody) continue;
                if (method.CilMethodBody is not { } body) continue;

                findings.AddRange(ScanMethod(method.FullName, body));
            }
        }

        return findings;
    }

    // ─── Per-method scan ─────────────────────────────────────────────────────

    private List<XorStringFinding> ScanMethod(string methodName, CilMethodBody body)
    {
        var findings = new List<XorStringFinding>();
        var instructions = body.Instructions;
        instructions.ExpandMacros();

        for (int i = 0; i < instructions.Count; i++)
        {
            var instr = instructions[i];

            if (instr.OpCode.Code != CilCode.Newarr) continue;
            if (instr.Operand?.ToString()?.Contains("Char") != true) continue;
            if (i == 0) continue;
            if (!IsLdcI4(instructions[i - 1], out int arraySize)) continue;
            if (arraySize <= 0 || arraySize > 512) continue;

            var pairs = TryExtractXorArray(instructions, i + 1, arraySize, out string calledMember);
            if (pairs.Count == 0) continue;

            findings.Add(new XorStringFinding(
                methodName,
                (int)instr.Offset,
                calledMember,
                pairs,
                new string(pairs.Select(p => p.ResolvedChar ?? '?').ToArray())
            ));
        }

        return findings;
    }

    // ─── XOR block extraction ────────────────────────────────────────────────

    private List<XorPair> TryExtractXorArray(
        CilInstructionCollection instructions,
        int startIdx,
        int arraySize,
        out string calledMember)
    {
        calledMember = "unknown";
        var pairs = new List<XorPair>();
        int idx = startIdx;

        // ── Detect post-newarr preamble ──────────────────────────────────────
        // Variant A: nothing (dup per element)
        // Variant B: [dup]  stloc V_N
        int arrayLocalIdx = -1;

        int peek = idx;
        if (peek < instructions.Count && instructions[peek].OpCode.Code == CilCode.Dup)
            peek++;
        if (peek < instructions.Count && instructions[peek].OpCode.Code == CilCode.Stloc)
        {
            arrayLocalIdx = GetLocalVarIndex(instructions[peek]);
            idx = peek + 1;
        }

        // ── Per-element loop ─────────────────────────────────────────────────
        int charIndex = 0;

        while (idx < instructions.Count && charIndex < arraySize)
        {
            // Array ref push:
            //   Variant A: dup
            //   Variant B: ldloc V_N
            if (arrayLocalIdx < 0)
            {
                if (instructions[idx].OpCode.Code != CilCode.Dup) break;
                idx++;
            }
            else
            {
                if (!IsLdloc(instructions[idx], arrayLocalIdx)) break;
                idx++;
            }

            if (idx >= instructions.Count) break;

            // Element index (consumed but not kept as an XOR operand)
            if (!IsLdcI4(instructions[idx], out _)) break;
            idx++;

            // ── Collect value/key operands until 'xor' ───────────────────────
            var operandStack = new List<(bool isLiteral, int value)>();

            while (idx < instructions.Count)
            {
                var cur = instructions[idx];

                if (IsLdcI4(cur, out int litVal))
                {
                    operandStack.Add((true, litVal));
                    idx++;
                }
                else if (cur.OpCode.Code == CilCode.Xor)
                {
                    idx++;
                    break;
                }
                else if (cur.OpCode.Code is CilCode.Ldsflda or CilCode.Ldflda)
                {
                    // Try to match the full field-byte-access pattern and read from FieldRva:
                    //   ldsflda <field> / [conv.i/u] / ldc.i4 N / add / ldind.u1 / [conv.i4/u2/i]
                    int advance = TryConsumeFieldByteAccess(
                        instructions, idx, out int rawByte, out bool byteResolved);

                    if (advance > 0)
                    {
                        operandStack.Add((byteResolved, byteResolved ? rawByte : -1));
                        idx += advance;
                    }
                    else
                    {
                        // Pattern not recognized — mark unknown and move past the ldsflda
                        operandStack.Add((false, -1));
                        idx++;
                    }
                }
                else if (cur.OpCode.Code is CilCode.Add or CilCode.Sub)
                {
                    // Pointer arithmetic — skip (not a new semantic operand)
                    idx++;
                }
                else
                {
                    break; // Unexpected — bail
                }
            }

            // ── stelem.i2 / stelem ───────────────────────────────────────────
            if (idx < instructions.Count &&
                instructions[idx].OpCode.Code is CilCode.Stelem_I2 or CilCode.Stelem)
            {
                idx++;
            }

            // ── Resolve XOR ──────────────────────────────────────────────────
            bool allLiteral = operandStack.Count >= 2 && operandStack.All(o => o.isLiteral);
            char? resolved = null;

            if (allLiteral)
            {
                int result = operandStack[0].value;
                for (int k = 1; k < operandStack.Count; k++)
                    result ^= operandStack[k].value;
                resolved = (char)(result & 0xFFFF);
            }

            string rawExpr = string.Join(" ^ ",
                operandStack.Select(o => o.isLiteral ? $"0x{o.value:X2}" : "ptr[?]"));

            pairs.Add(new XorPair(
                charIndex,
                allLiteral ? XorOperandType.Literal : XorOperandType.PointerByte,
                resolved,
                rawExpr
            ));

            charIndex++;
        }

        if (charIndex < 2) return [];

        // ── Find consumer ────────────────────────────────────────────────────
        for (int j = idx; j < Math.Min(idx + 15, instructions.Count); j++)
        {
            var op = instructions[j].OpCode.Code;
            if (op is CilCode.Newobj or CilCode.Call or CilCode.Callvirt)
            {
                calledMember = instructions[j].Operand?.ToString() ?? "unknown";
                break;
            }
        }

        return pairs;
    }

    // ─── Field-byte-access pattern ───────────────────────────────────────────

    /// <summary>
    /// Tries to match and consume the sequence:
    ///   ldsflda/ldflda &lt;field&gt; / [conv.i|conv.u] / ldc.i4 N / add / ldind.u1 / [conv.i4|conv.u2|conv.i]
    /// and resolve the byte value from the field's <c>FieldRva</c> static data.
    /// </summary>
    /// <returns>
    /// Number of instructions consumed (&gt; 0) if the pattern matched;
    /// 0 if not a field-byte-access at all (only the ldsflda was consumed by caller).
    /// <paramref name="byteResolved"/> is false if the pattern matched but bytes
    /// could not be read from the PE (runtime-initialized field).
    /// </returns>
    private static int TryConsumeFieldByteAccess(
        CilInstructionCollection instructions,
        int startIdx,
        out int rawByte,
        out bool byteResolved)
    {
        rawByte = 0;
        byteResolved = false;

        // Instruction 0: ldsflda / ldflda
        if (instructions[startIdx].Operand is not IFieldDescriptor fd) return 0;
        FieldDefinition? fieldDef = fd as FieldDefinition ?? fd.Resolve();

        int i = startIdx + 1;

        // Optional: conv.i or conv.u
        if (i < instructions.Count &&
            instructions[i].OpCode.Code is CilCode.Conv_I or CilCode.Conv_U)
            i++;

        // Required: ldc.i4 <offset>
        if (i >= instructions.Count || !IsLdcI4(instructions[i], out int offset))
            return 0;
        i++;

        // Required: add
        if (i >= instructions.Count || instructions[i].OpCode.Code != CilCode.Add)
            return 0;
        i++;

        // Required: ldind.u1
        if (i >= instructions.Count || instructions[i].OpCode.Code != CilCode.Ldind_U1)
            return 0;
        i++;

        // Optional: post-dereference conversion
        if (i < instructions.Count &&
            instructions[i].OpCode.Code is CilCode.Conv_I4 or CilCode.Conv_U2
                                         or CilCode.Conv_I  or CilCode.Conv_U)
            i++;

        int consumed = i - startIdx;

        // Try to read the byte from the field's static PE data (FieldRva)
        if (fieldDef is not null)
        {
            byte[]? data = GetFieldRvaBytes(fieldDef);
            if (data is not null && offset >= 0 && offset < data.Length)
            {
                rawByte = data[offset];
                byteResolved = true;
            }
        }

        return consumed;
    }

    /// <summary>
    /// Returns the raw bytes of a static field's FieldRva data, or null
    /// if the field has no embedded static data in the PE.
    /// </summary>
    private static byte[]? GetFieldRvaBytes(FieldDefinition field)
    {
        if (field.FieldRva is null) return null;

        if (field.FieldRva is DataSegment ds)
            return ds.Data;

        if (field.FieldRva is IReadableSegment rs)
        {
            var reader = rs.CreateReader();
            var buf = new byte[(int)reader.Length];
            reader.ReadBytes(buf, 0, buf.Length);
            return buf;
        }

        return null;
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    private static bool IsLdcI4(CilInstruction instr, out int value)
    {
        value = 0;
        if (instr.OpCode.Code is CilCode.Ldc_I4 or CilCode.Ldc_I4_S)
        {
            value = Convert.ToInt32(instr.Operand);
            return true;
        }
        if (instr.OpCode.Code >= CilCode.Ldc_I4_M1 && instr.OpCode.Code <= CilCode.Ldc_I4_8)
        {
            value = (int)instr.OpCode.Code - (int)CilCode.Ldc_I4_0;
            return true;
        }
        return false;
    }

    private static bool IsLdloc(CilInstruction instr, int varIndex)
        => instr.OpCode.Code == CilCode.Ldloc && GetLocalVarIndex(instr) == varIndex;

    private static int GetLocalVarIndex(CilInstruction instr)
    {
        if (instr.Operand is CilLocalVariable local) return local.Index;
        if (instr.Operand is int i) return i;
        return -1;
    }
}
