using SecApper.Cloud;
using Xunit;

namespace SecApper.Cloud.Tests;

/// <summary>FR-VLT-01: same cases as packages/cloud/test/passphrase.test.ts.</summary>
public class CommonPassphraseTests
{
    [Theory]
    [InlineData("Password@2026")]
    [InlineData("password1234")]
    [InlineData("Pakistan123456")]
    [InlineData("qwertyuiop!")]
    [InlineData("trustno199")]
    [InlineData("Secapper2027!")]
    [InlineData("1234567890")]
    [InlineData("aaaaaaaaaaaa")]
    [InlineData("iloveyou12345")]
    [InlineData("TRUSTNO1")]
    [InlineData("My Password 2026")]
    [InlineData("9876543210")]
    public void WellKnownPasswords_AreRefused(string p) => Assert.True(CommonPassphrases.IsCommon(p));

    [Theory]
    [InlineData("correct horse battery")]
    [InlineData("test vault phrase 2026")]
    [InlineData("first passphrase 123")]
    [InlineData("Blue-Kettle-Rain-77")]
    [InlineData("lahore rooftop mangoes")]
    public void OrdinaryPassphrases_AreAccepted(string p) => Assert.False(CommonPassphrases.IsCommon(p));
}
