// Secapper encryption format v1 — primitives (spec section 3).
// Must produce the same bytes as packages/crypto (TypeScript); both are checked against
// docs/design/crypto-test-vectors.json.
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace SecApper.Crypto;

/// <summary>Thrown when ciphertext does not open: wrong key, wrong context or changed data.</summary>
public sealed class DecryptException : Exception
{
    public DecryptException(string message = "Could not decrypt: wrong key or the data was changed.") : base(message) { }
}

public static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string text)
    {
        foreach (char c in text)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) throw new FormatException("Invalid base64url.");
        }
        string s = text.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s + new string('=', (4 - s.Length % 4) % 4));
    }
}

public sealed record KdfParams(string Algorithm, int Version, int MemoryKiB, int Iterations, int Parallelism, string Salt)
{
    public static KdfParams NewDefault() =>
        new("argon2id", 19, 65536, 3, 1, Base64Url.Encode(RandomNumberGenerator.GetBytes(16)));
}

public static class Primitives
{
    private const int TagSize = 16;
    private const int NonceSize = 12;

    /// <summary>Argon2id (v1.3) of the NFC-normalised passphrase: 32 bytes.</summary>
    public static byte[] DeriveKek(string passphrase, KdfParams kdf)
    {
        if (kdf.Algorithm != "argon2id" || kdf.Version != 19) throw new NotSupportedException("Unsupported KDF.");
        if (kdf.MemoryKiB < 65536 || kdf.Iterations < 3) throw new ArgumentException("KDF parameters are below the minimum.");
        using var argon = new Argon2id(Encoding.UTF8.GetBytes(passphrase.Normalize(NormalizationForm.FormC)))
        {
            Salt = Base64Url.Decode(kdf.Salt),
            DegreeOfParallelism = kdf.Parallelism,
            Iterations = kdf.Iterations,
            MemorySize = kdf.MemoryKiB,
        };
        return argon.GetBytes(32);
    }

    public static byte[] Hkdf(ReadOnlySpan<byte> ikm, string info, ReadOnlySpan<byte> salt = default, int length = 32)
    {
        var output = new byte[length];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, output, salt, Encoding.UTF8.GetBytes(info));
        return output;
    }

    public static byte[] HmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data) => HMACSHA256.HashData(key, data);

    /// <summary>AES-256-GCM. Returns ciphertext ‖ tag.</summary>
    public static byte[] GcmSeal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        if (key.Length != 32 || nonce.Length != NonceSize) throw new ArgumentException("Bad key or nonce length.");
        var output = new byte[plaintext.Length + TagSize];
        using var gcm = new AesGcm(key, TagSize);
        gcm.Encrypt(nonce, plaintext, output.AsSpan(0, plaintext.Length), output.AsSpan(plaintext.Length), aad);
        return output;
    }

    public static byte[] GcmOpen(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> aad)
    {
        if (key.Length != 32 || nonce.Length != NonceSize || sealedData.Length < TagSize) throw new DecryptException();
        int n = sealedData.Length - TagSize;
        var plaintext = new byte[n];
        try
        {
            using var gcm = new AesGcm(key, TagSize);
            gcm.Decrypt(nonce, sealedData[..n], sealedData[n..], plaintext, aad);
            return plaintext;
        }
        catch (CryptographicException)
        {
            throw new DecryptException();
        }
    }

    /// <summary>Envelope = nonce(12) ‖ ciphertext ‖ tag(16). Pass a nonce only in tests.</summary>
    public static byte[] EnvelopeSeal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad, byte[]? nonce = null)
    {
        nonce ??= RandomNumberGenerator.GetBytes(NonceSize);
        return [.. nonce, .. GcmSeal(key, nonce, plaintext, aad)];
    }

    public static byte[] EnvelopeOpen(ReadOnlySpan<byte> key, ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> aad)
    {
        if (envelope.Length < NonceSize + TagSize) throw new DecryptException();
        return GcmOpen(key, envelope[..NonceSize], envelope[NonceSize..], aad);
    }
}

/// <summary>Associated data for every encrypted value (spec sections 4–6).</summary>
public static class Aad
{
    private static byte[] Label(string label, ReadOnlySpan<byte> tail) => [.. Encoding.ASCII.GetBytes(label), .. tail];

    public static byte[] UuidBytes(string uuid) => Convert.FromHexString(uuid.Replace("-", ""));

    public static byte[] MasterKeyWrap(string userId) => Label("SCP1MKWP", Encoding.UTF8.GetBytes(userId));
    public static byte[] MasterKeyRecoveryWrap(string userId) => Label("SCP1MKRC", Encoding.UTF8.GetBytes(userId));
    public static byte[] RecoveryPrivateWrap(string userId) => Label("SCP1RPRV", Encoding.UTF8.GetBytes(userId));
    public static byte[] FileKey(string versionId) => Label("SCP1FKEY", UuidBytes(versionId));
    public static byte[] Metadata(string itemId) => Label("SCP1META", UuidBytes(itemId));
    public static byte[] FolderKeyWrap(string folderId) => Label("SCP1LFKW", UuidBytes(folderId));
    public static byte[] FolderKeySeal(string folderId) => Label("SCP1LFKS", UuidBytes(folderId));

    public static byte[] Chunk(string versionId, int index, bool isLast)
    {
        Span<byte> tail = stackalloc byte[21];
        UuidBytes(versionId).CopyTo(tail);
        BinaryPrimitives.WriteUInt32BigEndian(tail[16..], (uint)index);
        tail[20] = isLast ? (byte)1 : (byte)0;
        return Label("SCP1CHNK", tail);
    }
}
