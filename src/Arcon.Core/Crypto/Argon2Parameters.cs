namespace Arcon.Core.Crypto;

/// <summary>
/// Argon2id cost parameters. They are stored in the vault header so they can be raised later (crypto agility)
/// and are validated against the floors from docs/03 §1 on every open.
/// </summary>
public readonly record struct Argon2Parameters(uint MemoryKib, uint Iterations, byte Parallelism)
{
    /// <summary>docs/03 floor: never accept a vault below 46 MiB / 2 iterations.</summary>
    public const uint MinimumMemoryKib = 46 * 1024;

    public const uint MinimumIterations = 2;

    /// <summary>Upper bounds defend against malicious headers that would exhaust memory/CPU.</summary>
    public const uint MaximumMemoryKib = 4u * 1024 * 1024;

    public const uint MaximumIterations = 64;

    public const byte MaximumParallelism = 16;

    public static Argon2Parameters DesktopDefault { get; } = new(256 * 1024, 3, 4);

    public static Argon2Parameters MobileDefault { get; } = new(64 * 1024, 3, 2);

    /// <summary>Smallest legal parameters; used by tests and on very constrained devices.</summary>
    public static Argon2Parameters Floor { get; } = new(MinimumMemoryKib, MinimumIterations, 1);

    public bool MeetsFloor() =>
        MemoryKib >= MinimumMemoryKib && Iterations >= MinimumIterations && Parallelism >= 1;

    public bool IsSane() =>
        MemoryKib is >= MinimumMemoryKib and <= MaximumMemoryKib
        && Iterations is >= MinimumIterations and <= MaximumIterations
        && Parallelism is >= 1 and <= MaximumParallelism;
}
