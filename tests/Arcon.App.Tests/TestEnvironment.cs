using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.App.ViewModels;
using Arcon.Core;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Merge;
using Arcon.Storage;

namespace Arcon.App.Tests;

/// <summary>Throw-away profile with the real services; only the clipboard, the dialogs and the OS facilities are fakes.</summary>
internal sealed class TestEnvironment : IDisposable
{
    public TestEnvironment(
        IKeystore? keystore = null,
        IBiometricAuth? biometrics = null,
        IClock? clock = null,
        IBootSession? boot = null)
    {
        // Every assertion in these tests is written in English; the app language is global state.
        Localizer.Instance.SetCulture(Localizer.English);

        Root = Path.Combine(Path.GetTempPath(), "arcon-app-test-" + Guid.NewGuid().ToString("N"));
        Paths = new AppPaths(Root);
        Paths.EnsureCreated();

        Settings = new SettingsStore(Paths);
        Crypto = new BclCryptoProvider();
        Clock = clock ?? SystemClock.Instance;
        Repository = new VaultRepository(
            Paths.VaultDirectory,
            Crypto,
            new LocalFileStore(),
            new NullLocalSecretProtector(),
            Clock,
            backupCount: 3);

        Dialogs = new FakeDialogs();
        QuickUnlock = new QuickUnlockService(
            Paths.QuickUnlockFile,
            keystore ?? new NullKeystore(),
            biometrics ?? new NullBiometricAuth(),
            Clock,
            boot ?? new NullBootSession());

        Shell = new MainWindowViewModel(
            new VaultService(Repository, Crypto),
            Settings,
            new FakeClipboard(),
            Dialogs,
            QuickUnlock);
    }

    public string Root { get; }

    public AppPaths Paths { get; }

    public SettingsStore Settings { get; }

    public ICryptoProvider Crypto { get; }

    public IClock Clock { get; }

    public VaultRepository Repository { get; }

    public QuickUnlockService QuickUnlock { get; }

    public MainWindowViewModel Shell { get; }

    public FakeDialogs Dialogs { get; }

    public void Dispose()
    {
        Shell.Dispose();
        try
        {
            if (Directory.Exists(Root)) Directory.Delete(Root, recursive: true);
        }
        catch (IOException)
        {
            // Test cleanup only.
        }
    }
}

internal sealed class FakeClipboard : IClipboardService
{
    public string? Content { get; private set; }

    public Task CopyAsync(string text, CancellationToken cancellationToken = default)
    {
        Content = text;
        return Task.CompletedTask;
    }

    public Task CopySensitiveAsync(string text, TimeSpan clearAfter, CancellationToken cancellationToken = default)
    {
        Content = text;
        return Task.CompletedTask;
    }

    public Task ClearAsync(CancellationToken cancellationToken = default)
    {
        Content = null;
        return Task.CompletedTask;
    }
}

internal sealed class FakeDialogs : IFileDialogService
{
    public (string FileName, string Extension, string Content)? NextOpen { get; set; }

    public byte[]? SavedBytes { get; private set; }

    public Task<bool> SaveTextFileAsync(
        string title,
        string suggestedFileName,
        string extension,
        string content,
        CancellationToken cancellationToken = default) => Task.FromResult(false);

    public Task<bool> SaveBytesFileAsync(
        string title,
        string suggestedFileName,
        string extension,
        ReadOnlyMemory<byte> content,
        CancellationToken cancellationToken = default)
    {
        SavedBytes = content.ToArray();
        return Task.FromResult(true);
    }

    public Task<(string FileName, string Extension, string Content)?> OpenTextFileAsync(
        string title,
        string[] extensions,
        CancellationToken cancellationToken = default) => Task.FromResult(NextOpen);
}

/// <summary>In-memory stand-in for an OS keystore: AES-256-GCM under a random key that never leaves the fake.</summary>
internal sealed class FakeKeystore : IKeystore
{
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private byte[]? _key;

    public bool IsAvailable { get; set; } = true;

    public bool HasKey => _key is not null;

    /// <summary>Simulates an OS refusal (biometric/keystore policy) so failure paths can be exercised.</summary>
    public bool FailWrap { get; set; }

    /// <summary>Simulates a foreign key or a tampered blob: unwrap throws instead of returning plaintext.</summary>
    public bool FailUnwrap { get; set; }

    public int WrapCount { get; private set; }

    public Task<bool> EnsureKeyAsync(CancellationToken cancellationToken = default)
    {
        _key ??= RandomNumberGenerator.GetBytes(32);
        return Task.FromResult(true);
    }

    public Task<byte[]> WrapAsync(
        ReadOnlyMemory<byte> secret,
        ReadOnlyMemory<byte> associatedData,
        CancellationToken cancellationToken = default)
    {
        if (FailWrap) throw new KeystoreException("Simulated keystore failure.");
        var key = _key ?? throw new KeystoreUnavailableException("No device key.");

        WrapCount++;
        var wrapped = new byte[NonceLength + secret.Length + TagLength];
        var nonce = wrapped.AsSpan(0, NonceLength);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(key, TagLength);
        aes.Encrypt(
            nonce,
            secret.Span,
            wrapped.AsSpan(NonceLength, secret.Length),
            wrapped.AsSpan(NonceLength + secret.Length, TagLength),
            associatedData.Span);
        return Task.FromResult(wrapped);
    }

    public Task<byte[]> UnwrapAsync(
        ReadOnlyMemory<byte> wrapped,
        ReadOnlyMemory<byte> associatedData,
        CancellationToken cancellationToken = default)
    {
        if (FailUnwrap) throw new KeystoreException("Simulated keystore failure.");
        var key = _key ?? throw new KeystoreUnavailableException("No device key.");

        var nonce = wrapped.Span[..NonceLength];
        var length = wrapped.Length - NonceLength - TagLength;
        var plaintext = new byte[length];
        try
        {
            using var aes = new AesGcm(key, TagLength);
            aes.Decrypt(
                nonce,
                wrapped.Span.Slice(NonceLength, length),
                wrapped.Span.Slice(NonceLength + length, TagLength),
                plaintext,
                associatedData.Span);
            return Task.FromResult(plaintext);
        }
        catch (CryptographicException ex)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new KeystoreException("The device key could not authenticate the data.", ex);
        }
    }

    public Task DeleteKeyAsync(CancellationToken cancellationToken = default)
    {
        if (_key is not null) CryptographicOperations.ZeroMemory(_key);
        _key = null;
        return Task.CompletedTask;
    }
}

/// <summary>Scriptable biometric prompt.</summary>
internal sealed class FakeBiometrics : IBiometricAuth
{
    public bool IsAvailable { get; set; } = true;

    public BiometricResult NextResult { get; set; } = BiometricResult.Verified;

    public string? EnrollmentTag { get; set; }

    public int PromptCount { get; private set; }

    public Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default) => Task.FromResult(IsAvailable);

    public Task<BiometricResult> AuthenticateAsync(string reason, CancellationToken cancellationToken = default)
    {
        PromptCount++;
        return Task.FromResult(NextResult);
    }

    public Task<string?> GetEnrollmentTagAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(EnrollmentTag);
}

/// <summary>Controllable wall clock for expiry tests.</summary>
internal sealed class FakeClock : IClock
{
    private DateTimeOffset _now = new(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);

    public DateTimeOffset UtcNow => _now;

    public void Advance(TimeSpan delta) => _now = _now.Add(delta);
}

/// <summary>Boot id that tests can change to simulate a restart.</summary>
internal sealed class FakeBootSession : IBootSession
{
    public string? CurrentBootId { get; set; } = "boot-1";
}
