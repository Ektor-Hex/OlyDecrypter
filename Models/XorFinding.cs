namespace OlyDecrypter.Models;

public enum XorOperandType
{
    Literal,        // Both operands are compile-time constants → fully resolvable
    PointerByte,    // One operand is a pointer dereference → needs runtime
    Unknown
}

public record XorPair(
    int Index,
    XorOperandType Type,
    char? ResolvedChar,   // null if needs runtime
    string RawExpression  // human-readable original form
);

public record XorStringFinding(
    string MethodFullName,
    int ILOffset,
    string CalledMember,           // e.g. "Console.Title", "String.ctor", etc.
    List<XorPair> Pairs,
    string? StaticResult           // partial or full resolved string
)
{
    public bool IsFullyResolved => Pairs.All(p => p.ResolvedChar.HasValue);
    public int UnresolvedCount   => Pairs.Count(p => !p.ResolvedChar.HasValue);

    public string PartialString =>
        new string(Pairs.Select(p => p.ResolvedChar ?? '?').ToArray());
}
