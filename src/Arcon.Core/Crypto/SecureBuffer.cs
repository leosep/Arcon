using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Arcon.Core.Crypto;

/// <summary>
/// A fixed-size secret buffer that is pinned (no GC copies) and zeroed on dispose and at finalization.
/// Used for master-password-derived keys, the vault key and item subkeys (docs/01 §5).
/// </summary>
public sealed class SecureBuffer : IDisposable
{
    private GCHandle _handle;
    private byte[]? _buffer;

    public SecureBuffer(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        _buffer = new byte[length];
        _handle = GCHandle.Alloc(_buffer, GCHandleType.Pinned);
    }

    private SecureBuffer(byte[] owned)
    {
        _buffer = owned;
        _handle = GCHandle.Alloc(_buffer, GCHandleType.Pinned);
    }

    public int Length => _buffer?.Length ?? 0;

    public bool IsDisposed => _buffer is null;

    public Span<byte> Span
    {
        get
        {
            ObjectDisposedException.ThrowIf(_buffer is null, this);
            return _buffer;
        }
    }

    public ReadOnlySpan<byte> ReadOnlySpan
    {
        get
        {
            ObjectDisposedException.ThrowIf(_buffer is null, this);
            return _buffer;
        }
    }

    /// <summary>Copies <paramref name="source"/> into a new pinned buffer, then zeroes nothing (caller owns its copy).</summary>
    public static SecureBuffer From(ReadOnlySpan<byte> source)
    {
        var buffer = new byte[source.Length];
        source.CopyTo(buffer);
        return new SecureBuffer(buffer);
    }

    /// <summary>Best-effort page locking so the secret is not swapped to disk. Unsupported on some platforms.</summary>
    public bool TryLockMemory()
    {
        if (_buffer is null) return false;
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return VirtualLock(_handle.AddrOfPinnedObject(), (UIntPtr)_buffer.Length);
            }

            return mlock(_handle.AddrOfPinnedObject(), (UIntPtr)_buffer.Length) == 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        var buffer = Interlocked.Exchange(ref _buffer, null);
        if (buffer is null) return;

        CryptographicOperations.ZeroMemory(buffer);
        if (_handle.IsAllocated) _handle.Free();
        GC.SuppressFinalize(this);
    }

    ~SecureBuffer()
    {
        var buffer = _buffer;
        if (buffer is not null) CryptographicOperations.ZeroMemory(buffer);
        if (_handle.IsAllocated) _handle.Free();
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualLock(IntPtr address, UIntPtr size);

    [DllImport("libc", SetLastError = true)]
    private static extern int mlock(IntPtr address, UIntPtr size);
}
