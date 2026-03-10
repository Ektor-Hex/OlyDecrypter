using OlyDecrypter.Core;
using OlyDecrypter.DynamicResolver;
using OlyDecrypter.Models;
using OlyDecrypter.StaticAnalyzer;
using Spectre.Console;

Console.OutputEncoding = System.Text.Encoding.UTF8;

// ─── Banner ───────────────────────────────────────────────────────────────────

AnsiConsole.Write(
    new FigletText("OlyDecrypter")
        .Centered()
        .Color(Color.Cyan1));

AnsiConsole.MarkupLine(
    "[dim]                        by Ektor — XOR string solver for obfuscated .NET assemblies[/]");
AnsiConsole.WriteLine();

// ─── Input ────────────────────────────────────────────────────────────────────

string assemblyPath;
bool   skipDynamic;
bool   verbose;

if (args.Length > 0)
{
    assemblyPath = args[0];
    skipDynamic  = args.Contains("--static-only");
    verbose      = args.Contains("--verbose");
}
else
{
    assemblyPath = AnsiConsole.Prompt(
        new TextPrompt<string>("[cyan]Target path[/] [dim](.exe / .dll)[/]:")
            .ValidationErrorMessage("[red]File not found or invalid extension (.exe / .dll required)[/]")
            .Validate(p =>
            {
                string t = p.Trim().Trim('"');
                if (!File.Exists(t))
                    return ValidationResult.Error("[red]File not found[/]");
                string ext = Path.GetExtension(t).ToLowerInvariant();
                if (ext is not ".exe" and not ".dll")
                    return ValidationResult.Error("[red]Expected .exe or .dll[/]");
                return ValidationResult.Success();
            }))
        .Trim().Trim('"');

    skipDynamic = !AnsiConsole.Confirm(
        "[cyan]Run dynamic resolver?[/] [dim](launches target process)[/]");

    verbose = AnsiConsole.Confirm(
        "[cyan]Verbose IL trace?[/]", defaultValue: false);

    AnsiConsole.WriteLine();
}

if (!File.Exists(assemblyPath))
{
    AnsiConsole.MarkupLine($"[red][[!]] File not found: {Markup.Escape(assemblyPath)}[/]");
    return 1;
}

// ─── PHASE 1: Static IL scan ──────────────────────────────────────────────────

List<XorStringFinding> findings = [];

AnsiConsole.Status()
    .Spinner(Spinner.Known.Dots)
    .SpinnerStyle(Style.Parse("cyan bold"))
    .Start("[bold cyan][[1/3]][/] Static IL scan…", ctx =>
    {
        var scanner = new ILXorScanner(assemblyPath);
        findings = scanner.Scan();
    });

AnsiConsole.MarkupLine(
    $"[dim]        Patterns: [white]{findings.Count}[/]   " +
    $"Static OK: [green]{findings.Count(f => f.IsFullyResolved)}[/]   " +
    $"Needs runtime: [yellow]{findings.Count(f => !f.IsFullyResolved)}[/][/]");
AnsiConsole.WriteLine();

// ─── PHASE 2: Dynamic resolution ──────────────────────────────────────────────

var dynamicResults = new Dictionary<string, string>();

if (!skipDynamic && findings.Any(f => !f.IsFullyResolved))
{
    int captured = 0;

    await AnsiConsole.Status()
        .Spinner(Spinner.Known.Dots)
        .SpinnerStyle(Style.Parse("yellow bold"))
        .StartAsync("[bold yellow][[2/3]][/] Dynamic resolver (launching target)…", async ctx =>
        {
            var partial = findings
                .Where(f => !f.IsFullyResolved)
                .Select(f => f.MethodFullName)
                .ToList();

            try
            {
                var hookResolver = new RuntimeHookResolver(assemblyPath);
                dynamicResults = await hookResolver.ResolveAsync(partial);
                captured = dynamicResults.Count;
            }
            catch (Exception ex)
            {
                AnsiConsole.MarkupLine(
                    $"\n[red]      [[!]] Dynamic resolver failed: {Markup.Escape(ex.Message)}[/]");
            }
        });

    AnsiConsole.MarkupLine($"[dim]        Captured [cyan]{captured}[/] string(s) at runtime.[/]");
}
else if (skipDynamic)
{
    AnsiConsole.MarkupLine("[dim][[2/3]] Skipped — static-only mode.[/]");
}
else
{
    AnsiConsole.MarkupLine("[dim][[2/3]] All strings resolved statically — skipping runtime hook.[/]");
}

AnsiConsole.WriteLine();

// ─── REPORT ───────────────────────────────────────────────────────────────────

ReportBuilder.Print(findings, dynamicResults);

// ─── PATCHER ──────────────────────────────────────────────────────────────────

int patchable = findings.Count(f => f.IsFullyResolved) +
    dynamicResults.Count(d =>
        !findings.Any(f => f.IsFullyResolved && f.MethodFullName == d.Key));

if (patchable > 0 &&
    AnsiConsole.Confirm(
        $"\n[bold][[3/3]][/] Patch [green]{patchable}[/] resolved string(s) into a new binary?"))
{
    string outPath = string.Empty;

    try
    {
        AnsiConsole.Status()
            .Spinner(Spinner.Known.Dots)
            .SpinnerStyle(Style.Parse("green bold"))
            .Start("[bold green][[3/3]][/] Writing patched binary…", ctx =>
            {
                outPath = XorPatcher.Patch(assemblyPath, findings, dynamicResults);
            });

        if (!string.IsNullOrEmpty(outPath))
            AnsiConsole.MarkupLine(
                $"[green][[+]] Patched binary → [italic]{Markup.Escape(Path.GetFullPath(outPath))}[/][/]");
    }
    catch (Exception ex)
    {
        AnsiConsole.MarkupLine($"[red][[!]] Patcher failed: {Markup.Escape(ex.Message)}[/]");
    }
}

return 0;
