using System.Security.Cryptography;
using System.Text;
using Arcon.Core;
using Arcon.Core.Crypto;
using FluentAssertions;
using Xunit;

namespace Arcon.Core.Tests;

/// <summary>
/// Known-answer tests. Argon2id vectors were produced with the independent Python implementation
/// (argon2-cffi 25.1.0, low_level.hash_secret_raw) for exactly the parameter sets we use; HKDF and
/// AES-GCM are the published RFC 5869 / NIST SP 800-38D vectors.
/// </summary>
public sealed class CryptoVectorTests
{
    private static readonly BclCryptoProvider Crypto = new();

    [Fact]
    public void Sha256_MatchesKnownVector()
    {
        var hash = Crypto.Sha256(Encoding.ASCII.GetBytes("abc"));
        Convert.ToHexStringLower(hash).Should().Be("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    [Fact]
    public void Hkdf_MatchesRfc5869Case1()
    {
        var ikm = Enumerable.Repeat((byte)0x0b, 22).ToArray();
        var salt = Convert.FromHexString("000102030405060708090a0b0c");
        var info = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9");

        var okm = Crypto.Hkdf(ikm, salt, info, 42);
        Convert.ToHexStringLower(okm).Should()
            .Be("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    }

    [Fact]
    public void Hkdf_MatchesRfc5869Case3_EmptySaltAndInfo()
    {
        var ikm = Enumerable.Repeat((byte)0x0b, 22).ToArray();
        var okm = Crypto.Hkdf(ikm, ReadOnlySpan<byte>.Empty, ReadOnlySpan<byte>.Empty, 42);
        Convert.ToHexStringLower(okm).Should()
            .Be("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
    }

    [Fact]
    public void AesGcm_MatchesNistSp80038dCase()
    {
        var key = Convert.FromHexString("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        var nonce = Convert.FromHexString("cafebabefacedbaddecaf888");
        var plaintext = Convert.FromHexString(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" +
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
        var aad = Convert.FromHexString("feedfacedeadbeeffeedfacedeadbeefabaddad2");

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        Crypto.AeadEncrypt(key, nonce, plaintext, aad, ciphertext, tag);

        Convert.ToHexStringLower(ciphertext).Should().Be(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" +
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662");
        Convert.ToHexStringLower(tag).Should().Be("76fc6ece0f4e1768cddf8853bb2d551b");

        var decrypted = new byte[plaintext.Length];
        Crypto.AeadDecrypt(key, nonce, ciphertext, tag, aad, decrypted);
        decrypted.Should().Equal(plaintext);
    }

    [Fact]
    public void AesGcm_AnyTamperingFails()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = Encoding.UTF8.GetBytes("attack at dawn");
        var aad = Encoding.UTF8.GetBytes("aad");
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        Crypto.AeadEncrypt(key, nonce, plaintext, aad, ciphertext, tag);

        var tampered = (byte[])ciphertext.Clone();
        tampered[0] ^= 1;
        var output = new byte[plaintext.Length];
        var act = () => Crypto.AeadDecrypt(key, nonce, tampered, tag, aad, output);
        act.Should().Throw<AuthenticationFailedException>();

        var wrongAad = Encoding.UTF8.GetBytes("AAD");
        act = () => Crypto.AeadDecrypt(key, nonce, ciphertext, tag, wrongAad, output);
        act.Should().Throw<AuthenticationFailedException>();
    }

    [Theory]
    [InlineData(47104u, 2u, (byte)1, "93d15b13e0ce0e89a3f192c43a0dfa4b8d1b32c40401af4d937e03e78798e74d")]
    [InlineData(65536u, 3u, (byte)4, "6904f1422410f8360c6538300210a2868f5e80cd88606ec7d6e7e93b49983cea")]
    public void Argon2id_MatchesReferenceImplementation(uint memoryKib, uint iterations, byte parallelism, string expected)
    {
        var password = Enumerable.Repeat((byte)1, 32).ToArray();
        var salt = Enumerable.Repeat((byte)2, 32).ToArray();
        var output = Crypto.DeriveArgon2id(password, salt, new Argon2Parameters(memoryKib, iterations, parallelism), 32);
        Convert.ToHexStringLower(output).Should().Be(expected);
    }

    [Fact]
    public void Argon2id_RejectsParametersBelowFloor()
    {
        var password = Encoding.UTF8.GetBytes("password");
        var salt = new byte[32];
        var act = () => Crypto.DeriveArgon2id(password, salt, new Argon2Parameters(4096, 1, 1), 32);
        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public void FillRandom_DoesNotRepeat()
    {
        var first = new byte[32];
        var second = new byte[32];
        Crypto.FillRandom(first);
        Crypto.FillRandom(second);
        first.Should().NotEqual(second);
        first.Should().NotEqual(new byte[32]);
    }

    [Fact]
    public void FixedTimeEquals_BehavesLikeEquality()
    {
        var a = new byte[] { 1, 2, 3 };
        Crypto.FixedTimeEquals(a, new byte[] { 1, 2, 3 }).Should().BeTrue();
        Crypto.FixedTimeEquals(a, new byte[] { 1, 2, 4 }).Should().BeFalse();
    }
}
