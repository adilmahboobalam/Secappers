using System.Security.Cryptography;
using System.Text;

namespace SecApper.Security.Updates;

/// <summary>
/// Signed update manifests (FR-DSK-02). The release key signs every field of latest.json with
/// ECDSA P-256 / SHA-256 (tools/release/update-signing.mjs); the app checks it with the public key
/// below before it trusts the manifest's download link and SHA-256. Together they stop a changed
/// manifest or installer from being installed, even if the download server is taken over.
/// </summary>
public static class UpdateSigning
{
    /// <summary>
    /// The release public key (SubjectPublicKeyInfo, base64), printed by
    /// <c>node tools/release/update-signing.mjs keygen</c>. While it is empty (development builds)
    /// manifests are not required to be signed; once set, unsigned or altered manifests are refused.
    /// </summary>
    public const string EmbeddedPublicKey = "";

    /// <summary>The exact text that is signed: a fixed header and each field on its own line.</summary>
    public static byte[] SignedText(UpdateInfo u) => Encoding.UTF8.GetBytes(string.Join('\n',
        "secapper-update-manifest-v1",
        u.Version.Trim(),
        u.ReleaseDate.Trim(),
        u.DownloadUrl.Trim(),
        u.Sha256.Trim().ToLowerInvariant(),
        u.Mandatory ? "true" : "false",
        (u.MinSupportedVersion ?? "").Trim(),
        u.ReleaseNotes.Replace("\r\n", "\n")));

    /// <summary>True when <paramref name="u"/> carries a valid signature by the key.</summary>
    public static bool Verify(UpdateInfo u, string publicKeyBase64)
    {
        if (string.IsNullOrWhiteSpace(u.Signature)) return false;
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeyBase64.Trim()), out _);
            // r‖s, 64 bytes (IEEE P1363), as Node's crypto writes with dsaEncoding 'ieee-p1363'.
            return ecdsa.VerifyData(SignedText(u), Convert.FromBase64String(u.Signature.Trim()), HashAlgorithmName.SHA256);
        }
        catch (FormatException)
        {
            return false;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
