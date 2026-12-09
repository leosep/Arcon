using System.Security.Cryptography;
using Arcon.Core.Abstractions;

namespace Arcon.Desktop.Platform;

/// <summary>
/// Windows DPAPI protector for local, tamper-sensitive metadata (rollback marker, device id).
/// This is a platform-head service: Core and Storage stay free of platform APIs.
/// </summary>
public sealed class DpapiLocalSecretProtector : ILocalSecretProtector
{
    private static readonly byte[] Entropy = "arc/vault-meta/v1"u8.ToArray();

    public bool IsAvailable => OperatingSystem.IsWindows();

    public byte[] Protect(ReadOnlySpan<byte> data)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("DPAPI is only available on Windows.");
        }

        return ProtectedData.Protect(data.ToArray(), Entropy, DataProtectionScope.CurrentUser);
    }

    public byte[] Unprotect(ReadOnlySpan<byte> data)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("DPAPI is only available on Windows.");
        }

        return ProtectedData.Unprotect(data.ToArray(), Entropy, DataProtectionScope.CurrentUser);
    }
}
