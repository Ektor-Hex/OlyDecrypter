using OlyDecrypter.Models;
using Spectre.Console;

namespace OlyDecrypter.Core;

public static class ReportBuilder
{
    public static void Print(
        List<XorStringFinding> staticFindings,
        Dictionary<string, string> dynamicResults)
    {
        AnsiConsole.WriteLine();

        // ── Summary table ────────────────────────────────────────────────────
        int total         = staticFindings.Count;
        int fullyResolved = staticFindings.Count(f => f.IsFullyResolved);
        int partialCount  = total - fullyResolved;
        int dynHits       = dynamicResults.Count;

        var summary = new Table()
            .Border(TableBorder.Rounded)
            .AddColumn(new TableColumn("[bold]Metric[/]").LeftAligned())
            .AddColumn(new TableColumn("[bold]Count[/]").RightAligned());

        summary.AddRow("[white]XOR patterns found[/]",      $"[white]{total}[/]");
        summary.AddRow("[green]Fully resolved (static)[/]", $"[green]{fullyResolved}[/]");
        summary.AddRow("[yellow]Needs runtime[/]",          $"[yellow]{partialCount}[/]");
        summary.AddRow("[cyan]Dynamic captures[/]",         $"[cyan]{dynHits}[/]");

        AnsiConsole.Write(summary);
        AnsiConsole.WriteLine();

        // ── Findings table ───────────────────────────────────────────────────
        if (total > 0)
        {
            var table = new Table()
                .Border(TableBorder.Rounded)
                .AddColumn(new TableColumn("[bold]Method[/]").LeftAligned())
                .AddColumn(new TableColumn("[bold]Offset[/]").RightAligned())
                .AddColumn(new TableColumn("[bold]Chars[/]").RightAligned())
                .AddColumn(new TableColumn("[bold]Status[/]").Centered())
                .AddColumn(new TableColumn("[bold]Resolved String[/]").LeftAligned());

            foreach (var f in staticFindings)
            {
                string status;
                string value;

                if (f.IsFullyResolved)
                {
                    status = "[green]Static[/]";
                    value  = $"[green]\"{Markup.Escape(Truncate(f.StaticResult ?? "", 60))}\"[/]";
                }
                else if (dynamicResults.TryGetValue(f.MethodFullName, out string? dyn))
                {
                    status = "[cyan]Dynamic[/]";
                    value  = $"[cyan]\"{Markup.Escape(Truncate(dyn, 60))}\"[/]";
                }
                else
                {
                    status = "[yellow]Partial[/]";
                    value  = $"[yellow]\"{Markup.Escape(Truncate(f.PartialString, 60))}\"[/]";
                }

                table.AddRow(
                    Markup.Escape(Truncate(f.MethodFullName, 55)),
                    $"0x{f.ILOffset:X4}",
                    f.Pairs.Count.ToString(),
                    status,
                    value);
            }

            AnsiConsole.Write(table);
            AnsiConsole.WriteLine();
        }

        SaveJson(staticFindings, dynamicResults);
    }

    // ── JSON export ──────────────────────────────────────────────────────────

    private static void SaveJson(
        List<XorStringFinding> findings,
        Dictionary<string, string> dynamicResults)
    {
        var output = findings.Select(f => new
        {
            f.MethodFullName,
            f.ILOffset,
            f.CalledMember,
            StaticPartial   = f.PartialString,
            IsFullyResolved = f.IsFullyResolved,
            DynamicResult   = dynamicResults.TryGetValue(f.MethodFullName, out var d) ? d : null,
            Pairs = f.Pairs.Select(p => new
            {
                p.Index,
                Type = p.Type.ToString(),
                Char = p.ResolvedChar?.ToString(),
                p.RawExpression
            })
        });

        string json = System.Text.Json.JsonSerializer.Serialize(output,
            new System.Text.Json.JsonSerializerOptions { WriteIndented = true });

        string outPath = "xor_results.json";
        File.WriteAllText(outPath, json);
        AnsiConsole.MarkupLine($"[dim][[+]] Full results saved → [italic]{Markup.Escape(Path.GetFullPath(outPath))}[/][/]");
    }

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : "..." + s[^(max - 3)..];
}
