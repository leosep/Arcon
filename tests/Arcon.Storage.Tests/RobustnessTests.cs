using System.Security.Cryptography;
using Arcon.Core;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Merge;
using Arcon.Core.Models;
using Arcon.Core.Session;
using Arcon.Core.Vault;
using FluentAssertions;
using Xunit;

namespace Arcon.Storage.Tests;

/// <summary>What is left on disk and in memory when a write fails half-way (docs/adr/0014).</summary>
public sealed class RobustnessTests : IDisposable
{
    private const string Password = "correct horse battery staple 42";
    private const string NewPassword = "a completely different passphrase 2026";
    private static readonly ICryptoProvider Crypto = new BclCryptoProvider();
    private static readonly Argon2Parameters Kdf = Argon2Parameters.Floor;

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "arcon-robust-" + Guid.NewGuid().ToString("N"));
    private readonly FailingStore _store = new();
    private readonly SettableClock _clock = new() { UtcNow = DateTimeOffset.UtcNow };

    public RobustnessTests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task AFailedPasswordChange_KeepsTheOldCredentialsOnDiskAndInTheSession()
    {
        using var repository = NewRepository();
        using var secretKey = await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: true);
        var key = secretKey!.Bytes.ToArray();

        using (var vault = await repository.UnlockAsync(Password.AsMemory(), key))
        {
            _store.FailWritesTo = repository.VaultPath;
            var act = () => repository.ChangeMasterPasswordAsync(
                vault, Password.AsMemory(), key, NewPassword.AsMemory(), Kdf, SecretKeyChange.Rotate);
            await act.Should().ThrowAsync<IOException>();

            // The next ordinary save must not quietly switch the file to the password change that was reported as failed.
            _store.FailWritesTo = null;
            vault.AddItem(Note("after"));
            await repository.SaveAsync(vault);
        }

        using var reopened = await repository.UnlockAsync(Password.AsMemory(), key);
        reopened.Document.Items.Should().ContainSingle();
    }

    /// <summary>The recovery documented in ADR 0014 for vaults that lost their Secret Key in 0.9.0/0.9.1.</summary>
    [Fact]
    public async Task ABackupFromBeforeThePasswordChange_OpensWithTheOriginalCredentials()
    {
        using var repository = NewRepository();
        using var secretKey = await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: true);
        var key = secretKey!.Bytes.ToArray();
        using (var vault = await repository.UnlockAsync(Password.AsMemory(), key))
        {
            vault.AddItem(Note("mine"));
            await repository.SaveAsync(vault);
            using var lost = await repository.ChangeMasterPasswordAsync(
                vault, Password.AsMemory(), key, NewPassword.AsMemory(), Kdf, SecretKeyChange.Rotate);
        }

        File.Copy(repository.BackupPath(1), repository.VaultPath, overwrite: true);
        File.Delete(repository.MetadataPath);

        using var recovered = await repository.UnlockAsync(Password.AsMemory(), key);
        recovered.Document.Items.Should().ContainSingle().Which.Payload.Title.Should().Be("mine");
    }

    [Fact]
    public async Task APasswordChangeWhoseMarkerCannotBeWritten_StillSucceeds_BecauseTheFileAlreadyChanged()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
        using (var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty))
        {
            _store.FailWritesTo = repository.MetadataPath;
            await repository.ChangeMasterPasswordAsync(
                vault, Password.AsMemory(), ReadOnlyMemory<byte>.Empty, NewPassword.AsMemory(), Kdf, SecretKeyChange.Keep);
            _store.FailWritesTo = null;
        }

        using var reopened = await repository.UnlockAsync(NewPassword.AsMemory(), ReadOnlyMemory<byte>.Empty);
        reopened.Document.Items.Should().BeEmpty();
    }

    [Fact]
    public async Task RepeatedFailedSaves_DoNotPushOutTheOlderBackups()
    {
        using var repository = NewRepository(backups: 3);
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
        using (var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty))
        {
            for (var i = 0; i < 4; i++)
            {
                vault.AddItem(Note("n" + i));
                await repository.SaveAsync(vault);
            }

            _store.FailWritesTo = repository.VaultPath;
            for (var i = 0; i < 4; i++)
            {
                var act = () => repository.SaveAsync(vault);
                await act.Should().ThrowAsync<IOException>();
            }

            _store.FailWritesTo = null;
        }

        var contents = new List<string>();
        foreach (var path in repository.ListBackups()) contents.Add(Convert.ToHexString(await File.ReadAllBytesAsync(path)));
        contents.Should().HaveCount(3).And.OnlyHaveUniqueItems();
    }

    [Fact]
    public async Task ACreationThatFailsHalfWay_LeavesNoVaultNobodyCanOpen()
    {
        using var repository = NewRepository();
        _store.FailWritesTo = repository.MetadataPath;
        var act = () => repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: true);
        await act.Should().ThrowAsync<IOException>();

        (await repository.VaultExistsAsync()).Should().BeFalse();
        _store.FailWritesTo = null;
        using var secretKey = await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: true);
        secretKey.Should().NotBeNull();
    }

    [Fact]
    public async Task AnEditAfterTheWallClockWentBack_IsStillNewerThanWhatItReplaces()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
        string id;
        HlcStamp before;
        using (var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty))
        {
            id = vault.AddItem(Note("a")).Id;
            before = vault.Document.Find(id)!.Payload.Modified;
            await repository.SaveAsync(vault);
        }

        _clock.UtcNow -= TimeSpan.FromDays(1);
        using var later = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        later.UpdateItem(id, payload => payload.Title = "b");
        (later.Document.Find(id)!.Payload.Modified > before).Should().BeTrue();
    }

    [Fact]
    public async Task MetadataFromAnotherUser_IsReportedAsSuch_NotAsACrash()
    {
        using (var repository = NewRepository(new Protector()))
        {
            await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
        }

        using var foreign = NewRepository(new Protector { Refuses = true });
        var act = async () =>
        {
            using var vault = await foreign.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        };
        await act.Should().ThrowAsync<LocalMetadataUnreadableException>();
    }

    [Fact]
    public async Task ASnapshot_UndoesAddsEditsDeletesAndRestores()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
        using var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        var edited = vault.AddItem(Note("edited")).Id;
        var deleted = vault.AddItem(Note("deleted")).Id;
        var trashed = vault.AddItem(Note("trashed")).Id;
        vault.DeleteItem(trashed);

        var snapshot = vault.TakeSnapshot();
        vault.UpdateItem(edited, payload => payload.Title = "changed");
        vault.DeleteItem(deleted);
        vault.RestoreItem(trashed);
        vault.AddItem(Note("new"));
        vault.Restore(snapshot);

        vault.Document.Items.Should().HaveCount(3);
        vault.Document.Find(edited)!.Payload.Title.Should().Be("edited");
        vault.Document.Find(deleted)!.Payload.Deleted.Should().BeNull();
        vault.Document.Find(trashed)!.Payload.Deleted.Should().NotBeNull();
    }

    private VaultRepository NewRepository(ILocalSecretProtector? protector = null, int backups = 5) =>
        new(_directory, Crypto, _store, protector ?? new NullLocalSecretProtector(), _clock, backups);

    private static ItemPayload Note(string title) => new() { Type = ItemType.SecureNote, Title = title };

    private sealed class SettableClock : IClock
    {
        public DateTimeOffset UtcNow { get; set; }
    }

    private sealed class Protector : ILocalSecretProtector
    {
        public bool Refuses { get; init; }

        public bool IsAvailable => true;

        public byte[] Protect(ReadOnlySpan<byte> data) => data.ToArray();

        public byte[] Unprotect(ReadOnlySpan<byte> data) =>
            Refuses ? throw new CryptographicException("Key not valid for use in specified state.") : data.ToArray();
    }

    /// <summary>The real store, except that writing one chosen file fails like a full or failing disk.</summary>
    private sealed class FailingStore : ISecureFileStore
    {
        private readonly LocalFileStore _inner = new();

        public string? FailWritesTo { get; set; }

        public Task WriteAtomicAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
            path == FailWritesTo
                ? Task.FromException(new IOException("Simulated disk failure."))
                : _inner.WriteAtomicAsync(path, data, cancellationToken);

        public Task<bool> ExistsAsync(string path, CancellationToken cancellationToken = default) =>
            _inner.ExistsAsync(path, cancellationToken);

        public Task<byte[]?> ReadAsync(string path, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(path, cancellationToken);

        public Task MoveAsync(string sourcePath, string destinationPath, bool overwrite, CancellationToken cancellationToken = default) =>
            _inner.MoveAsync(sourcePath, destinationPath, overwrite, cancellationToken);

        public Task CopyAsync(string sourcePath, string destinationPath, bool overwrite, CancellationToken cancellationToken = default) =>
            _inner.CopyAsync(sourcePath, destinationPath, overwrite, cancellationToken);

        public Task DeleteAsync(string path, CancellationToken cancellationToken = default) =>
            _inner.DeleteAsync(path, cancellationToken);

        public Task SecureDeleteAsync(string path, CancellationToken cancellationToken = default) =>
            _inner.SecureDeleteAsync(path, cancellationToken);
    }
}
