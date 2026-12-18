using System.Text;
using Arcon.Core;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Models;
using Arcon.Core.Session;
using Arcon.Core.Vault;
using Arcon.Storage;
using FluentAssertions;
using Xunit;

namespace Arcon.Storage.Tests;

public sealed class VaultRepositoryTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "arcon-tests-" + Guid.NewGuid().ToString("N"));
    private static readonly ICryptoProvider Crypto = new BclCryptoProvider();
    private static readonly Argon2Parameters Kdf = Argon2Parameters.Floor;
    private const string Password = "correct horse battery staple 42";

    public VaultRepositoryTests() => Directory.CreateDirectory(_directory);

    private VaultRepository NewRepository(ILocalSecretProtector? protector = null, int backups = 5) =>
        new(_directory, Crypto, protector: protector ?? new NullLocalSecretProtector(), backupCount: backups);

    [Fact]
    public async Task CreateThenUnlock_RoundTrips()
    {
        using var repository = NewRepository();
        using var secretKey = await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: true);
        secretKey.Should().NotBeNull();

        (await repository.VaultExistsAsync()).Should().BeTrue();
        var probe = await repository.ProbeAsync();
        probe.Exists.Should().BeTrue();
        probe.RequiresSecretKey.Should().BeTrue();

        using var vault = await repository.UnlockAsync(Password.AsMemory(), secretKey!.Bytes.ToArray());
        vault.Document.Items.Should().BeEmpty();
        vault.DeviceId.Should().HaveLength(16);
    }

    [Fact]
    public async Task Unlock_WithoutSecretKey_FailsClosed()
    {
        using var repository = NewRepository();
        using var secretKey = await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: true);
        secretKey.Should().NotBeNull();

        var act = async () =>
        {
            using var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        };
        await act.Should().ThrowAsync<AuthenticationFailedException>();
    }

    [Fact]
    public async Task Unlock_WithWrongPassword_FailsClosed()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);

        var act = async () =>
        {
            using var vault = await repository.UnlockAsync("not the password at all".AsMemory(), ReadOnlyMemory<byte>.Empty);
        };
        await act.Should().ThrowAsync<AuthenticationFailedException>();
    }

    [Fact]
    public async Task Create_TwiceInTheSameFolder_IsRejected()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);

        var act = async () => await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    [Fact]
    public async Task Save_PersistsItems_AndReloadsThem()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);

        using (var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty))
        {
            vault.AddItem(new ItemPayload
            {
                Type = ItemType.Login,
                Title = "GitHub",
                Login = new LoginFields { Username = "octocat", Password = "s3cr3t-Pa55phrase!" },
            });
            await repository.SaveAsync(vault);
        }

        using var reopened = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        var item = reopened.Document.Items.Should().ContainSingle().Subject;
        item.Payload.Title.Should().Be("GitHub");
        item.Payload.Login!.Password.Should().Be("s3cr3t-Pa55phrase!");
        item.Revision.Should().Be(1);
        reopened.Document.Manifest.Revision.Should().Be(2);
    }

    [Fact]
    public async Task Save_RotatesRollingBackups_AndTheyStayReadable()
    {
        using var repository = NewRepository(backups: 3);
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);

        using var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        for (var i = 1; i <= 6; i++)
        {
            vault.AddItem(new ItemPayload
            {
                Type = ItemType.SecureNote,
                Title = $"Note {i}",
                SecureNote = new SecureNoteFields { Body = "body " + i },
            });
            await repository.SaveAsync(vault);
        }

        repository.ListBackups().Should().HaveCount(3);
        var newestBackup = await repository.ReadBackupAsync(1, Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        newestBackup.Items.Should().HaveCount(5, "backup 1 is the file as of the previous save");
    }

    [Fact]
    public async Task ReplayingAnOlderFile_IsDetected()
    {
        using var repository = NewRepository(backups: 2);
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);

        using (var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty))
        {
            vault.AddItem(new ItemPayload { Type = ItemType.SecureNote, Title = "One" });
            await repository.SaveAsync(vault);
            vault.AddItem(new ItemPayload { Type = ItemType.SecureNote, Title = "Two" });
            await repository.SaveAsync(vault);
        }

        // Simulate the cloud/local attacker restoring yesterday's file.
        File.Copy(repository.BackupPath(1), repository.VaultPath, overwrite: true);

        var act = async () =>
        {
            using var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        };
        await act.Should().ThrowAsync<RollbackDetectedException>();
    }

    [Fact]
    public async Task TamperedVaultFile_IsRejected()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);

        var bytes = await File.ReadAllBytesAsync(repository.VaultPath);
        bytes[^1] ^= 0x01;
        await File.WriteAllBytesAsync(repository.VaultPath, bytes);

        var act = async () =>
        {
            using var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        };
        await act.Should().ThrowAsync<ArconException>();
    }

    [Fact]
    public async Task CorruptMetadata_FailsClosed()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
        await File.WriteAllBytesAsync(repository.MetadataPath, Encoding.UTF8.GetBytes("not json at all"));

        var act = async () =>
        {
            using var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        };
        await act.Should().ThrowAsync<VaultCorruptException>();
    }

    [Fact]
    public async Task VaultFileReplacedByAnotherVault_IsRejected()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
        var originalBytes = await File.ReadAllBytesAsync(repository.VaultPath);

        var otherDirectory = Path.Combine(_directory, "other");
        Directory.CreateDirectory(otherDirectory);
        using (var other = new VaultRepository(otherDirectory, Crypto, backupCount: 0))
        {
            await other.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
            File.Copy(other.VaultPath, repository.VaultPath, overwrite: true);
        }

        var act = async () =>
        {
            using var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        };
        await act.Should().ThrowAsync<VaultCorruptException>();

        await File.WriteAllBytesAsync(repository.VaultPath, originalBytes);
    }

    [Fact]
    public async Task ChangeMasterPassword_RewrapsAndOldPasswordStopsWorking()
    {
        const string newPassword = "a completely different passphrase 2026";
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);

        using (var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty))
        {
            vault.AddItem(new ItemPayload { Type = ItemType.SecureNote, Title = "Keep me" });
            await repository.SaveAsync(vault);
            await repository.ChangeMasterPasswordAsync(
                vault,
                Password.AsMemory(),
                ReadOnlyMemory<byte>.Empty,
                newPassword.AsMemory(),
                Kdf,
                SecretKeyChange.Keep);
        }

        using var reopened = await repository.UnlockAsync(newPassword.AsMemory(), ReadOnlyMemory<byte>.Empty);
        reopened.Document.Items.Should().ContainSingle().Which.Payload.Title.Should().Be("Keep me");

        var act = async () =>
        {
            using var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        };
        await act.Should().ThrowAsync<AuthenticationFailedException>();
    }

    [Fact]
    public async Task DeviceId_IsStableAcrossUnlocks()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);

        string first;
        using (var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty))
        {
            first = vault.DeviceId;
        }

        using var second = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty);
        second.DeviceId.Should().Be(first);
    }

    [Fact]
    public async Task Writes_LeaveNoPlaintextOrTemporaryFiles()
    {
        const string secretTitle = "MY-SECRET-TITLE-9f3a";
        const string secretPassword = "MY-SECRET-PASSWORD-9f3a";

        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
        using (var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty))
        {
            vault.AddItem(new ItemPayload
            {
                Type = ItemType.Login,
                Title = secretTitle,
                Notes = "very private note",
                Login = new LoginFields { Username = "user", Password = secretPassword },
            });
            await repository.SaveAsync(vault);
        }

        foreach (var file in Directory.GetFiles(_directory))
        {
            Path.GetFileName(file).Should().NotEndWith(".tmp");
            var bytes = await File.ReadAllBytesAsync(file);
            var text = Encoding.UTF8.GetString(bytes);
            text.Should().NotContain(secretTitle, $"plaintext leaked into {Path.GetFileName(file)}");
            text.Should().NotContain(secretPassword, $"plaintext leaked into {Path.GetFileName(file)}");
            text.Should().NotContain("very private note", $"plaintext leaked into {Path.GetFileName(file)}");
        }
    }

    [Fact]
    public async Task Metadata_DoesNotContainItemDataOrPassword()
    {
        using var repository = NewRepository();
        await repository.CreateAsync(Password.AsMemory(), Kdf, useSecretKey: false);
        using (var vault = await repository.UnlockAsync(Password.AsMemory(), ReadOnlyMemory<byte>.Empty))
        {
            vault.AddItem(new ItemPayload { Type = ItemType.SecureNote, Title = "TITLE-abc", SecureNote = new SecureNoteFields { Body = "BODY-abc" } });
            await repository.SaveAsync(vault);
        }

        var metadata = await File.ReadAllTextAsync(repository.MetadataPath);
        metadata.Should().NotContain("TITLE-abc");
        metadata.Should().NotContain("BODY-abc");
        metadata.Should().NotContain(Password);
        metadata.Should().Contain("lastRevision");
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
            // Test cleanup only.
        }
    }
}
