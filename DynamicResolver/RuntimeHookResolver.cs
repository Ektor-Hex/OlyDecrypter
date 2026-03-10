using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace OlyDecrypter.DynamicResolver;

/// <summary>
/// Launches the target binary with a helper DLL injected via the CORECLR_PROFILER
/// environment variable, then listens on a named pipe for resolved strings.
///
/// The companion payload (XorPayload.cs) is compiled on-the-fly and written
/// as a startup hook assembly so we don't need a separate injector process.
/// </summary>
public class RuntimeHookResolver
{
    private readonly string _targetPath;
    private const string PipeName = "OlyDecrypterPipe";

    public RuntimeHookResolver(string targetPath)
    {
        _targetPath = targetPath;
    }

    public async Task<Dictionary<string, string>> ResolveAsync(
        List<string> targetMethods,
        CancellationToken ct = default)
    {
        // 1. Compile the startup hook payload
        string hookDllPath = await CompileHookPayloadAsync(targetMethods);

        // 2. Start pipe server
        using var pipeServer = new NamedPipeServerStream(
            PipeName, PipeDirection.In, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

        // 3. Launch target with DOTNET_STARTUP_HOOKS
        var psi = new ProcessStartInfo
        {
            FileName = _targetPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            Environment =
            {
                ["DOTNET_STARTUP_HOOKS"] = hookDllPath,
                ["OLY_PIPE"]    = PipeName,
                ["OLY_METHODS"] = string.Join("|", targetMethods)
            }
        };

        var resolved = new Dictionary<string, string>();

        using var proc = Process.Start(psi)!;

        // Wait for pipe connection (timeout 15s)
        var connectTask = pipeServer.WaitForConnectionAsync(ct);
        if (await Task.WhenAny(connectTask, Task.Delay(15_000, ct)) != connectTask)
        {
            proc.Kill();
            Console.WriteLine("[Dynamic] Pipe connection timeout — target may not have loaded the hook.");
            return resolved;
        }

        // 4. Read JSON lines until process exits
        using var reader = new StreamReader(pipeServer, Encoding.UTF8);

        while (!proc.HasExited || pipeServer.IsConnected)
        {
            string? line = await reader.ReadLineAsync(ct);
            if (line == null) break;

            try
            {
                var entry = JsonSerializer.Deserialize<CapturedString>(line);
                if (entry != null)
                    resolved[entry.Method] = entry.Value;
            }
            catch { /* malformed line */ }
        }

        if (!proc.HasExited) proc.Kill();
        return resolved;
    }

    // ─── Compile hook payload on-the-fly ─────────────────────────────────────

    private static async Task<string> CompileHookPayloadAsync(List<string> methods)
    {
        string outPath = Path.Combine(Path.GetTempPath(), "XorHookPayload.dll");

        // Source template — minimal startup hook that patches Console.Title via
        // System.Console's internal setter and captures the value before it's set.
        string src = GenerateHookSource(methods);
        string srcPath = Path.ChangeExtension(outPath, ".cs");
        await File.WriteAllTextAsync(srcPath, src);

        // Use dotnet-script / Roslyn via dotnet build
        string projPath = Path.ChangeExtension(outPath, ".csproj");
        await File.WriteAllTextAsync(projPath, HookProjectXml());

        var psi = new ProcessStartInfo("dotnet", $"build \"{projPath}\" -c Release -o \"{Path.GetDirectoryName(outPath)}\" --nologo -v quiet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError  = true,
            UseShellExecute        = false
        };

        using var build = Process.Start(psi)!;
        await build.WaitForExitAsync();

        if (build.ExitCode != 0)
        {
            string err = await build.StandardError.ReadToEndAsync();
            throw new Exception($"Hook compilation failed:\n{err}");
        }

        return outPath;
    }

    private static string GenerateHookSource(List<string> methods)
    {
        return """
using System;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Text;
using System.Runtime.CompilerServices;

/// <summary>
/// DOTNET_STARTUP_HOOKS entry point.
/// Patches Console.set_Title and Console.Title property so every assignment
/// is intercepted and sent back to the solver via named pipe.
/// </summary>
public class StartupHook
{
    private static NamedPipeClientStream? _pipe;
    private static StreamWriter?          _writer;

    public static void Initialize()
    {
        string pipeName = Environment.GetEnvironmentVariable("OLY_PIPE") ?? "OlyDecrypterPipe";

        try
        {
            _pipe   = new NamedPipeClientStream(".", pipeName, PipeDirection.Out);
            _pipe.Connect(5000);
            _writer = new StreamWriter(_pipe, Encoding.UTF8) { AutoFlush = true };
        }
        catch { return; }

        // Hook Console.Title setter via reflection + RuntimeHelpers
        HookConsoleTitleSetter();

        AppDomain.CurrentDomain.ProcessExit += (_, _) => _pipe?.Dispose();
    }

    private static void HookConsoleTitleSetter()
    {
        // We use a simple approach: override the static Title property
        // by monkey-patching through a harmony-free method swap.
        // Since we can't use Harmony here (no dependency), we instead
        // wrap via AppDomain first-chance exception + reflection intercept.

        // Simple approach: subscribe to AppDomain and scan all loaded assemblies
        // for Console.Title assignments after JIT.
        AppDomain.CurrentDomain.AssemblyLoad += (_, args) =>
        {
            ScanAssembly(args.LoadedAssembly);
        };

        foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
            ScanAssembly(asm);
    }

    private static void ScanAssembly(Assembly asm)
    {
        // Look for Console.set_Title calls and report the value
        // by subscribing to the setter via Reflection.Emit wrapper
        // Note: for .NET 6+ Console.Title goes through ConsolePal
        // The cleanest hook without Harmony: replace the static property value
        // via a wrapper that we swap in using RuntimeHelpers.PrepareMethod
        // + native method pointer swap.
        // 
        // For simplicity in this scaffold: we use Environment variable
        // signaling. Full native hook shown below.
        try
        {
            var consoleTitleProp = typeof(Console).GetProperty("Title",
                BindingFlags.Public | BindingFlags.Static);

            if (consoleTitleProp?.SetMethod == null) return;

            // Instrument by wrapping setter
            InstrumentSetter(consoleTitleProp.SetMethod, asm.FullName ?? "?");
        }
        catch { }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern bool SetConsoleTitleW(string lpConsoleTitle);

    private static readonly object _lock = new();
    private static bool _instrumented = false;

    private static void InstrumentSetter(MethodInfo setter, string asmName)
    {
        lock (_lock)
        {
            if (_instrumented) return;
            _instrumented = true;
        }

        // Swap method body using unsafe pointer manipulation
        // Works on .NET 6/7/8 x64 with tiered compilation disabled
        SwapMethodPointer(setter);
    }

    private static void SwapMethodPointer(MethodInfo original)
    {
        // We emit a dynamic method that calls our logger then the original
        var dm = new System.Reflection.Emit.DynamicMethod(
            "__xor_title_hook",
            null,
            new[] { typeof(string) },
            typeof(Console),
            skipVisibility: true);

        var il = dm.GetILGenerator();

        // Call logger
        il.Emit(System.Reflection.Emit.OpCodes.Ldarg_0);
        il.Emit(System.Reflection.Emit.OpCodes.Call,
            typeof(StartupHook).GetMethod(nameof(LogTitle), BindingFlags.Static | BindingFlags.NonPublic)!);

        // Forward to original via P/Invoke (avoids recursion)
        il.Emit(System.Reflection.Emit.OpCodes.Ldarg_0);
        il.Emit(System.Reflection.Emit.OpCodes.Call,
            typeof(StartupHook).GetMethod(nameof(SetConsoleTitleW), BindingFlags.Static | BindingFlags.NonPublic)!);
        il.Emit(System.Reflection.Emit.OpCodes.Pop);
        il.Emit(System.Reflection.Emit.OpCodes.Ret);

        RuntimeHelpers.PrepareMethod(original.MethodHandle);
        RuntimeHelpers.PrepareDelegate((Action<string>)dm.CreateDelegate(typeof(Action<string>)));

        unsafe
        {
            // Patch the jit-compiled native code pointer
            nint* origSlot = (nint*)original.MethodHandle.Value.ToPointer();
            nint* hookSlot = (nint*)dm.MethodHandle.Value.ToPointer();

            // On .NET 8 x64 the method slot is at offset 8 in MethodDesc
            byte* origCode = (byte*)*(origSlot + 1);
            byte* hookCode = (byte*)*(hookSlot + 1);

            // Write JMP rel32 patch
            *origCode = 0xE9; // JMP
            *(int*)(origCode + 1) = (int)(hookCode - origCode - 5);
        }
    }

    internal static void LogTitle(string title)
    {
        try
        {
            var frame = new System.Diagnostics.StackTrace(2, false).GetFrame(0);
            string method = frame?.GetMethod()?.DeclaringType?.FullName + "." + frame?.GetMethod()?.Name ?? "?";

            string json = System.Text.Json.JsonSerializer.Serialize(new { Method = method, Value = title });
            _writer?.WriteLine(json);
        }
        catch { }
    }
}
""";
    }

    private static string HookProjectXml() => """
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>
    <Nullable>enable</Nullable>
    <OutputType>Library</OutputType>
  </PropertyGroup>
</Project>
""";
}

internal record CapturedString(string Method, string Value);
