using System.Text.RegularExpressions;

namespace SecApper.Cloud;

/// <summary>
/// Refuses vault passphrases built on well-known passwords (FR-VLT-01): a common word with digits
/// or symbols added ("Password@2026"), one repeated character, or a counting sequence. Same rule and
/// list as isCommonPassphrase() in packages/cloud.
/// </summary>
public static class CommonPassphrases
{
    private static readonly HashSet<string> Words = new(StringComparer.Ordinal)
    {
        "password", "passw0rd", "qwerty", "qwertyuiop", "asdfghjkl", "zxcvbnm", "qazwsx", "1q2w3e4r", "iloveyou", "sunshine", "princess", "football", "baseball", "cricket", "welcome", "letmein", "monkey", "dragon", "master", "superman", "batman", "trustno1", "trustno", "admin", "administrator", "secapper", "secret", "pakistan", "lahore", "karachi", "islamabad", "starwars", "whatever", "computer", "internet", "freedom", "shadow", "abc", "abcdef", "abcdefghij", "hello", "hellohello", "loveyou", "mypassword", "changeme", "default", "vault", "myvault", "passphrase", "mypassphrase"
    };

    public static bool IsCommon(string p)
    {
        string lower = Regex.Replace(p.ToLowerInvariant(), @"\s+", "");
        string whole = Regex.Replace(lower, "[^a-z0-9]", "");
        string core = Regex.Replace(Regex.Replace(Regex.Replace(lower, "[^a-z0-9]+$", ""), "[0-9]+$", ""), "[^a-z0-9]", "");
        if (core.Length == 0 || Words.Contains(core) || Words.Contains(whole)) return true;
        if (Regex.IsMatch(lower, @"^(.)\1+$")) return true;
        bool digitsOnly = lower.All(char.IsAsciiDigit);
        return digitsOnly && ("01234567890123456789".Contains(lower) || "98765432109876543210".Contains(lower));
    }
}
