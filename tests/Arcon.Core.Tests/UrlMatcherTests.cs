using Arcon.Core.Browser;
using FluentAssertions;
using Xunit;

namespace Arcon.Core.Tests;

/// <summary>
/// Autofill URL matching is an anti-phishing control (docs/02 T8): these tests pin the "fail closed" behaviour.
/// </summary>
public sealed class UrlMatcherTests
{
    [Theory]
    [InlineData("https://example.com", "https://example.com/login?next=/x", UrlMatchStrength.ExactHost)]
    [InlineData("https://example.com/account", "https://example.com", UrlMatchStrength.ExactHost)]
    [InlineData("example.com", "https://example.com", UrlMatchStrength.ExactHost)]
    [InlineData("https://www.example.com", "https://example.com", UrlMatchStrength.WwwAlias)]
    [InlineData("https://example.com", "https://www.example.com", UrlMatchStrength.WwwAlias)]
    [InlineData("http://example.com", "https://example.com", UrlMatchStrength.ExactHost)]
    [InlineData("https://EXAMPLE.com", "https://example.com", UrlMatchStrength.ExactHost)]
    public void MatchingUrls_AreRecognised(string stored, string page, UrlMatchStrength expected)
    {
        var match = UrlMatcher.Match(stored, new Uri(page));

        match.Strength.Should().Be(expected);
        match.IsMatch.Should().BeTrue();
        match.NeedsWarning.Should().Be(expected == UrlMatchStrength.WwwAlias);
    }

    [Theory]
    [InlineData("https://example.com", "https://mail.example.com")]
    [InlineData("https://example.com", "https://example.com.evil.test")]
    [InlineData("https://example.com", "https://evil-example.com")]
    [InlineData("https://example.com", "https://example.com.evil.test/login")]
    [InlineData("https://example.com", "https://sub.example.co")]
    [InlineData("https://example.com:8443", "https://example.com")]
    [InlineData("https://example.com", "https://example.com:8443")]
    [InlineData("https://example.com", "http://example.com")]
    [InlineData("http://example.com:8080", "https://example.com")]
    public void NearMisses_DoNotMatch(string stored, string page)
    {
        UrlMatcher.Match(stored, new Uri(page)).IsMatch.Should().BeFalse();
    }

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("data:text/html,<script>")]
    [InlineData("file:///C:/secrets.txt")]
    [InlineData("chrome-extension://abcdef/page.html")]
    [InlineData("ftp://example.com")]
    [InlineData("")]
    public void NonWebSchemes_AreNeverMatched(string stored)
    {
        UrlMatcher.Match(stored, new Uri("https://example.com")).IsMatch.Should().BeFalse();
    }

    [Theory]
    [InlineData("file:///C:/x")]
    [InlineData("javascript:alert(1)")]
    [InlineData("about:blank")]
    public void PagesWithNonWebSchemes_AreNeverFilled(string page)
    {
        var uri = new Uri(page);
        UrlMatcher.IsFillableScheme(uri).Should().BeFalse();
        UrlMatcher.Match("https://example.com", uri).IsMatch.Should().BeFalse();
        UrlMatcher.DescribeOrigin(uri).Should().BeNull();
    }

    [Theory]
    [InlineData("https://bücher.example", "https://xn--bcher-kva.example", true)]
    [InlineData("https://xn--bcher-kva.example", "https://BÜCHER.example", true)]
    public void InternationalisedHosts_AreComparedAsPunycode(string stored, string page, bool expected)
    {
        UrlMatcher.Match(stored, new Uri(page)).IsMatch.Should().Be(expected);
    }

    [Fact]
    public void NullAndMalformedInputs_DoNotThrow()
    {
        UrlMatcher.Match(null, new Uri("https://example.com")).IsMatch.Should().BeFalse();
        UrlMatcher.Match("https://example.com", null).IsMatch.Should().BeFalse();
        UrlMatcher.Match("   ", new Uri("https://example.com")).IsMatch.Should().BeFalse();
        UrlMatcher.Match("https://", new Uri("https://example.com")).IsMatch.Should().BeFalse();
        UrlMatcher.Match(new string('a', 4096), new Uri("https://example.com")).IsMatch.Should().BeFalse();
    }

    [Theory]
    [InlineData("https://example.com", "https://example.com", true)]
    [InlineData("https://example.com/a", "https://example.com/b", true)]
    [InlineData("https://example.com", "https://www.example.com", false)]
    [InlineData("https://example.com", "http://example.com", false)]
    [InlineData("https://example.com:8443", "https://example.com", false)]
    [InlineData("https://example.com", "https://other.test", false)]
    public void SameOrigin_ComparesSchemeHostAndPort(string first, string second, bool expected)
    {
        UrlMatcher.IsSameOrigin(new Uri(first), new Uri(second)).Should().Be(expected);
    }

    [Fact]
    public void OriginDescriptions_KeepSchemeHostAndExplicitPortOnly()
    {
        UrlMatcher.DescribeOrigin(new Uri("https://example.com/login?token=secret#frag"))
            .Should().Be("https://example.com");
        UrlMatcher.DescribeOrigin(new Uri("https://example.com:8443/x"))
            .Should().Be("https://example.com:8443");
        UrlMatcher.DescribeOrigin(new Uri("http://example.com:80/"))
            .Should().Be("http://example.com");
        UrlMatcher.DescribeOrigin(null).Should().BeNull();
    }
}
