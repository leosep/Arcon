using System.Diagnostics;
using System.Security.Cryptography;
using Arcon.Core.Crypto;

namespace Arcon.App.Services;

/// <summary>
/// Picks Argon2id parameters for this device at vault creation (docs/03 §1: aim for roughly 500–800 ms,
/// never below the floors). The measured cost is stored in the header, so other devices simply honour it.
/// </summary>
public static class KdfCalibrator
{
    private static readonly byte[] ProbeSalt = new byte[32];

    private static readonly byte[] ProbePassword = "arcon-kdf-calibration"u8.ToArray();

    public static TimeSpan TargetDuration { get; } = TimeSpan.FromMilliseconds(650);

    public static async Task<Argon2Parameters> CalibrateAsync(
        ICryptoProvider crypto,
        Argon2Parameters baseline,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(crypto);

        var memoryKib = Math.Max(baseline.MemoryKib, Argon2Parameters.MinimumMemoryKib);
        var parallelism = Math.Max(baseline.Parallelism, (byte)1);

        return await Task.Run(
            () =>
            {
                // Measure the legal floor (2 iterations): one iteration alone is not a valid parameter set.
                var floor = new Argon2Parameters(memoryKib, Argon2Parameters.MinimumIterations, parallelism);
                var elapsed = Measure(crypto, floor, cancellationToken);
                var perIteration = elapsed.TotalMilliseconds / Argon2Parameters.MinimumIterations;
                var iterations = perIteration <= 0.1
                    ? (int)baseline.Iterations
                    : (int)Math.Round(TargetDuration.TotalMilliseconds / perIteration);

                iterations = Math.Clamp(iterations, (int)Argon2Parameters.MinimumIterations, 6);
                return new Argon2Parameters(memoryKib, (uint)iterations, parallelism);
            },
            cancellationToken).ConfigureAwait(false);
    }

    private static TimeSpan Measure(ICryptoProvider crypto, Argon2Parameters parameters, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var stopwatch = Stopwatch.StartNew();
        var derived = crypto.DeriveArgon2id(ProbePassword, ProbeSalt, parameters, 32);
        stopwatch.Stop();
        CryptographicOperations.ZeroMemory(derived);
        return stopwatch.Elapsed;
    }
}
