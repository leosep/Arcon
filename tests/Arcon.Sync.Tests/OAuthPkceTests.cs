using System.Security.Cryptography;
using System.Text;
using Arcon.Sync.OAuth;
using FluentAssertions;
using Xunit;

namespace Arcon.Sync.Tests;

public sealed class OAuthPkceTests
{
    /// <summary>RFC 7636 Appendix B: the S256 challenge of the RFC's example verifier.</summary>
    [Fact]
    public void CreateChallenge_MatchesRfc7636Vector()
    {
        const string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        OAuthPkce.CreateChallenge(verifier).Should().Be("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    [Fact]
    public void CreateChallenge_IsDefinedBySha256()
    {
        var verifier = OAuthPkce.CreateVerifier();
        var expected = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

        OAuthPkce.CreateChallenge(verifier).Should().Be(expected);
    }

    [Fact]
    public void CreateVerifier_Is43CharsOfBase64Url_AndUnique()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < 32; i++)
        {
            var verifier = OAuthPkce.CreateVerifier();
            verifier.Should().HaveLength(43);
            verifier.Should().MatchRegex("^[A-Za-z0-9_-]+$");
            seen.Add(verifier).Should().BeTrue("every verifier must come from the CSPRNG");
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("too-short")]
    [InlineData("has a space in the middle of the verifier value 000000000")]
    [InlineData("bad+characters+that+are+not+base64url+but+long+enough+to+pass+the+length")]
    public void ValidateVerifier_RejectsInvalidValues(string verifier)
    {
        var act = () => OAuthPkce.CreateChallenge(verifier);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ValidateVerifier_RejectsOverlongValue()
    {
        var tooLong = new string('a', OAuthPkce.MaximumVerifierLength + 1);
        var act = () => OAuthPkce.CreateChallenge(tooLong);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Base64UrlEncode_HasNoPaddingAndUsesUrlAlphabet()
    {
        OAuthPkce.Base64UrlEncode(new byte[] { 0xfb, 0xff, 0xbf }).Should().Be("-_-_");
        OAuthPkce.Base64UrlEncode(Array.Empty<byte>()).Should().BeEmpty();
    }
}
