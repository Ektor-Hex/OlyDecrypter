using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Serialized;
using AsmResolver.PE.DotNet.Cil;
using OlyDecrypter.Models;

namespace OlyDecrypter.Core;

/// <summary>
/// Rewrites a .NET assembly, replacing fully-resolved char[] XOR patterns
/// with a direct <c>ldstr</c> instruction for each plain-text string.
///
/// Replacement strategy per finding:
///   BEFORE:  ldc.i4 N  / newarr char / dup / ldc.i4 0 / ldc.i4 X / ldc.i4 K / xor / stelem.i2 … (×N) / newobj String(char[])
///   AFTER:   ldstr "plaintext"
///
/// The entire block (from the ldc.i4 size push before newarr up through and
/// including the final consumer instruction) is replaced by a single ldstr,
/// and all remaining instructions in that block become nop.
/// </summary>
public static class XorPatcher
{
    public static string Patch(string assemblyPath, List<XorStringFinding> findings,
                               Dictionary<string, string> dynamicResults)
    {
        // Build the set of resolvable strings keyed by (methodFullName, ilOffset).
        // We prefer the static result; fall back to dynamic.
        var resolved = BuildResolvedMap(findings, dynamicResults);

        if (resolved.Count == 0)
        {
            Console.WriteLine("[Patcher] No fully-resolved findings to patch.");
            return string.Empty;
        }

        // Load module with write support
        var module = ModuleDefinition.FromFile(assemblyPath,
            new ModuleReaderParameters(AppContext.BaseDirectory));

        int patchCount = 0;

        foreach (var type in module.GetAllTypes())
        {
            foreach (var method in type.Methods)
            {
                if (!method.HasMethodBody) continue;
                if (method.CilMethodBody is not { } body) continue;

                patchCount += PatchMethod(body, method.FullName, resolved);
            }
        }

        Console.WriteLine($"[Patcher] Patched {patchCount} XOR string(s).");

        // Determine output path
        string dir  = Path.GetDirectoryName(assemblyPath) ?? ".";
        string name = Path.GetFileNameWithoutExtension(assemblyPath);
        string ext  = Path.GetExtension(assemblyPath);          // .exe or .dll
        string outPath = Path.Combine(dir, $"{name}_patched{ext}");

        module.Write(outPath);
        return outPath;
    }

    // ─── Core rewrite logic ──────────────────────────────────────────────────

    private static int PatchMethod(
        CilMethodBody body,
        string methodFullName,
        Dictionary<(string method, int offset), string> resolved)
    {
        var instructions = body.Instructions;
        instructions.ExpandMacros();

        int patched = 0;

        for (int i = 0; i < instructions.Count; i++)
        {
            var instr = instructions[i];

            // Match: newarr [...]System.Char
            if (instr.OpCode.Code != CilCode.Newarr) continue;
            if (instr.Operand?.ToString()?.Contains("Char") != true) continue;

            int newarrIdx = i;
            int ilOffset  = (int)instr.Offset;

            // The ldc.i4 <size> is at i-1
            int sizeIdx = i - 1;
            if (sizeIdx < 0) continue;
            if (!IsLdcI4(instructions[sizeIdx], out int arraySize)) continue;
            if (arraySize <= 0 || arraySize > 512) continue;

            // Do we have a resolved string for this location?
            if (!resolved.TryGetValue((methodFullName, ilOffset), out string? plainText))
                continue;

            // Find the end of the XOR block: scan forward for the consumer
            // (newobj / call / callvirt) that immediately follows all stelem.i2 ops.
            int consumerIdx = FindConsumerIndex(instructions, newarrIdx + 1, arraySize);
            if (consumerIdx < 0) continue;

            // Replace sizeIdx with ldstr plainText; nop everything else through consumerIdx
            instructions[sizeIdx].ReplaceWith(CilOpCodes.Ldstr, plainText);

            for (int k = newarrIdx; k <= consumerIdx; k++)
                instructions[k].ReplaceWith(CilOpCodes.Nop);

            patched++;

            // i will be incremented by the for-loop; re-check from sizeIdx next round
            i = sizeIdx;
        }

        if (patched > 0)
            body.Instructions.OptimizeMacros();

        return patched;
    }

    /// <summary>
    /// Scans forward from <paramref name="startIdx"/> to find the instruction
    /// that consumes the finished char[] (newobj / call / callvirt).
    /// Returns -1 if not found within a reasonable window.
    /// </summary>
    private static int FindConsumerIndex(
        CilInstructionCollection instructions, int startIdx, int arraySize)
    {
        // Each char can take up to ~12 instructions with the ldsflda/FieldRva pattern:
        //   ldloc + ldc.i4(idx) + ldsflda + conv.i + ldc.i4(off) + add + ldind.u1 + conv.i4
        //   + ldc.i4(key) + xor + stelem.i2 = 11 + optional dup/stloc preamble
        int limit = Math.Min(startIdx + arraySize * 14 + 40, instructions.Count);

        for (int j = startIdx; j < limit; j++)
        {
            var code = instructions[j].OpCode.Code;
            if (code is CilCode.Newobj or CilCode.Call or CilCode.Callvirt)
            {
                string? operand = instructions[j].Operand?.ToString();
                if (operand != null &&
                    (operand.Contains("String") || operand.Contains("Console")))
                    return j;
            }
        }

        return -1;
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    private static Dictionary<(string, int), string> BuildResolvedMap(
        List<XorStringFinding> findings,
        Dictionary<string, string> dynamicResults)
    {
        var map = new Dictionary<(string, int), string>();

        foreach (var f in findings)
        {
            string? text = null;

            if (f.IsFullyResolved && f.StaticResult is { Length: > 0 })
                text = f.StaticResult;
            else if (dynamicResults.TryGetValue(f.MethodFullName, out var dyn))
                text = dyn;

            if (text != null)
                map[(f.MethodFullName, f.ILOffset)] = text;
        }

        return map;
    }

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
}
