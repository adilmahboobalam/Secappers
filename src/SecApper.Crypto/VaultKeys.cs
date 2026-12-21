// Account keys, recovery key and locked-folder sealing (spec sections 4 and 6).
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace SecApper.Crypto;

/// <summary>What the server stores (spec 4.4). Never contains an unwrapped key.</summary>
public sealed record KeyBundle(
    [property: JsonPropertyName("formatVersion")] int FormatVersion,
    [property: JsonPropertyName("kdf")] KdfParamsDto Kdf,
    [property: JsonPropertyName("wrappedMasterKey")] string WrappedMasterKey,
    [property: JsonPropertyName("wrappedMasterKeyRecovery")] string WrappedMasterKeyRecovery,
    [property: JsonPropertyName("recoveryPublicKey")] string RecoveryPublicKey,
    [property: JsonPropertyName("wrappedRecoveryPrivateKey")] string WrappedRecoveryPrivateKey);

/// <summary>JSON shape of <see cref="KdfParams"/>.</summary>
public sealed record KdfParamsDto(
    [property: JsonPropertyName("algorithm")] string Algorithm,
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("memoryKiB")] int MemoryKiB,
    [property: JsonPropertyName("iterations")] int Iterations,
    [property: JsonPropertyName("parallelism")] int Parallelism,
    [property: JsonPropertyName("salt")] string Salt)
{
    public KdfParams ToParams() => new(Algorithm, Version, MemoryKiB, Iterations, Parallelism, Salt);
    public static KdfParamsDto From(KdfParams p) => new(p.Algorithm, p.Version, p.MemoryKiB, p.Iterations, p.Parallelism, p.Salt);
}

public sealed record Subkeys(byte[] FileKeyWrapKey, byte[] MetadataKey, byte[] DedupKey)
{
    /// <summary>Subkeys of the master key, or of a locked folder's key.</summary>
    public static Subkeys Derive(ReadOnlySpan<byte> rootKey) => new(
        Primitives.Hkdf(rootKey, "secapper/v1/file-key-wrap"),
        Primitives.Hkdf(rootKey, "secapper/v1/metadata"),
        Primitives.Hkdf(rootKey, "secapper/v1/dedup"));
}

public sealed record NewVault(KeyBundle Bundle, byte[] MasterKey, string RecoveryKeyText);

public static class VaultKeys
{
    public static byte[] DeriveRecoveryKek(ReadOnlySpan<byte> recoveryKey) => Primitives.Hkdf(recoveryKey, "secapper/v1/recovery-kek");

    /// <summary>Vault setup: new master key, recovery key and recovery key pair.</summary>
    public static NewVault Create(string userId, string passphrase, KdfParams? kdf = null)
    {
        kdf ??= KdfParams.NewDefault();
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);
        byte[] recoveryKey = RandomNumberGenerator.GetBytes(32);
        byte[] kek = Primitives.DeriveKek(passphrase, kdf);
        byte[] recoveryKek = DeriveRecoveryKek(recoveryKey);

        using var pair = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var p = pair.ExportParameters(includePrivateParameters: true);
        byte[] publicRaw = Ecies.PublicRaw(p.Q);

        var bundle = new KeyBundle(
            1,
            KdfParamsDto.From(kdf),
            Base64Url.Encode(Primitives.EnvelopeSeal(kek, masterKey, Aad.MasterKeyWrap(userId))),
            Base64Url.Encode(Primitives.EnvelopeSeal(recoveryKek, masterKey, Aad.MasterKeyRecoveryWrap(userId))),
            Base64Url.Encode(publicRaw),
            Base64Url.Encode(Primitives.EnvelopeSeal(recoveryKek, p.D!, Aad.RecoveryPrivateWrap(userId))));

        CryptographicOperations.ZeroMemory(kek);
        CryptographicOperations.ZeroMemory(recoveryKek);
        CryptographicOperations.ZeroMemory(p.D);
        string text = RecoveryKeyCodec.Format(recoveryKey);
        CryptographicOperations.ZeroMemory(recoveryKey);
        return new NewVault(bundle, masterKey, text);
    }

    /// <summary>Opens the vault with the passphrase. Throws <see cref="DecryptException"/> if it is wrong.</summary>
    public static byte[] UnlockWithPassphrase(string userId, KeyBundle bundle, string passphrase)
    {
        byte[] kek = Primitives.DeriveKek(passphrase, bundle.Kdf.ToParams());
        try
        {
            return Primitives.EnvelopeOpen(kek, Base64Url.Decode(bundle.WrappedMasterKey), Aad.MasterKeyWrap(userId));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>Opens the vault with the recovery key text.</summary>
    public static byte[] UnlockWithRecoveryKey(string userId, KeyBundle bundle, string recoveryKeyText)
    {
        byte[] rk = DeriveRecoveryKek(RecoveryKeyCodec.Parse(recoveryKeyText));
        try
        {
            return Primitives.EnvelopeOpen(rk, Base64Url.Decode(bundle.WrappedMasterKeyRecovery), Aad.MasterKeyRecoveryWrap(userId));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rk);
        }
    }

    /// <summary>New passphrase wrapping (change passphrase, or set one after recovery).</summary>
    public static (KdfParams Kdf, string WrappedMasterKey) RewrapMasterKey(string userId, ReadOnlySpan<byte> masterKey, string newPassphrase, KdfParams? kdf = null)
    {
        kdf ??= KdfParams.NewDefault();
        byte[] kek = Primitives.DeriveKek(newPassphrase, kdf);
        try
        {
            return (kdf, Base64Url.Encode(Primitives.EnvelopeSeal(kek, masterKey, Aad.MasterKeyWrap(userId))));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }
}

/// <summary>Recovery key shown to people (spec 4.6): 14 groups of 4 Crockford Base32 characters.</summary>
public static class RecoveryKeyCodec
{
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    private static string Base32(ReadOnlySpan<byte> bytes)
    {
        var sb = new StringBuilder();
        int bits = 0, value = 0;
        foreach (byte b in bytes)
        {
            value = ((value << 8) | b) & 0xffff;
            bits += 8;
            while (bits >= 5)
            {
                sb.Append(Alphabet[(value >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }
        if (bits > 0) sb.Append(Alphabet[(value << (5 - bits)) & 31]);
        return sb.ToString();
    }

    private static string Checksum(ReadOnlySpan<byte> key) => Base32(SHA256.HashData(key).AsSpan(0, 3))[..4];

    public static string Format(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32) throw new ArgumentException("A recovery key is 32 bytes.");
        string all = Base32(key) + Checksum(key);
        return string.Join('-', Enumerable.Range(0, 14).Select(i => all.Substring(i * 4, 4)));
    }

    /// <summary>Accepts lower case, spaces and the look-alikes O→0 and I/L→1.</summary>
    public static byte[] Parse(string text)
    {
        string clean = new string(text.ToUpperInvariant().Where(c => c is not ('-' or ' ' or '\t' or '\r' or '\n')).ToArray())
            .Replace('O', '0').Replace('I', '1').Replace('L', '1');
        if (clean.Length != 56 || clean.Any(c => !Alphabet.Contains(c)))
            throw new FormatException("A recovery key has 56 letters and digits.");
        var output = new List<byte>(33);
        int bits = 0, value = 0;
        foreach (char c in clean[..52])
        {
            value = ((value << 5) | Alphabet.IndexOf(c)) & 0xffff;
            bits += 5;
            if (bits >= 8)
            {
                output.Add((byte)((value >> (bits - 8)) & 0xff));
                bits -= 8;
            }
        }
        byte[] key = output.Take(32).ToArray();
        if (Checksum(key) != clean[52..]) throw new FormatException("This recovery key has a typo.");
        return key;
    }
}

/// <summary>ECIES over P-256 (spec 6.2): ephemeralPublic(65) ‖ envelope.</summary>
public static class Ecies
{
    public static byte[] PublicRaw(ECPoint q) => [0x04, .. q.X!, .. q.Y!];

    private static ECPoint ToPoint(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != 65 || raw[0] != 0x04) throw new ArgumentException("Expected an uncompressed P-256 point.");
        return new ECPoint { X = raw[1..33].ToArray(), Y = raw[33..65].ToArray() };
    }

    private static ECDiffieHellman Import(ReadOnlySpan<byte> publicRaw, byte[]? privateRaw = null) =>
        ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = ToPoint(publicRaw), D = privateRaw });

    private static byte[] Key(ECDiffieHellman me, ReadOnlySpan<byte> peerPublic, ReadOnlySpan<byte> ephPublic, ReadOnlySpan<byte> recipientPublic)
    {
        using var peer = Import(peerPublic);
        byte[] shared = me.DeriveRawSecretAgreement(peer.PublicKey);
        try
        {
            return Primitives.Hkdf(shared, "secapper/v1/ecies", [.. ephPublic, .. recipientPublic]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
        }
    }

    /// <summary>Seals to a public key. <paramref name="ephemeralPrivate"/>/<paramref name="ephemeralPublic"/> and <paramref name="nonce"/> are for tests only.</summary>
    public static byte[] Seal(ReadOnlySpan<byte> recipientPublic, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad,
        byte[]? ephemeralPrivate = null, byte[]? ephemeralPublic = null, byte[]? nonce = null)
    {
        using var eph = ephemeralPrivate is null
            ? ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256)
            : Import(ephemeralPublic!, ephemeralPrivate);
        byte[] ephPublic = PublicRaw(eph.ExportParameters(false).Q);
        byte[] key = Key(eph, recipientPublic, ephPublic, recipientPublic);
        try
        {
            return [.. ephPublic, .. Primitives.EnvelopeSeal(key, plaintext, aad, nonce)];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static byte[] Open(byte[] recipientPrivate, ReadOnlySpan<byte> recipientPublic, ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> aad)
    {
        if (sealedData.Length < 65 + 28) throw new DecryptException();
        byte[] key;
        try
        {
            using var me = Import(recipientPublic, recipientPrivate);
            key = Key(me, sealedData[..65], sealedData[..65], recipientPublic);
        }
        catch (CryptographicException)
        {
            throw new DecryptException();
        }
        try
        {
            return Primitives.EnvelopeOpen(key, sealedData[65..], aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}

/// <summary>What the server stores for a locked folder (spec 6.1).</summary>
public sealed record FolderLock(
    [property: JsonPropertyName("kdf")] KdfParamsDto Kdf,
    [property: JsonPropertyName("wrappedFolderKey")] string WrappedFolderKey,
    [property: JsonPropertyName("sealedFolderKey")] string SealedFolderKey);

/// <summary>The request for a new recovery key, and the key to show once (FR-VLT-07).</summary>
public sealed record NewRecoveryKey(
    string WrappedMasterKeyRecovery, string RecoveryPublicKey, string WrappedRecoveryPrivateKey,
    IReadOnlyList<(string ItemId, string SealedFolderKey)> SealedFolderKeys, string RecoveryKeyText);

/// <summary>Locked folders (spec 6): a folder key wrapped by its password and sealed to the recovery key.</summary>
public static class FolderLocks
{
    /// <summary>A new folder key, wrapped with the password and sealed to the recovery public key.</summary>
    public static (FolderLock Lock, byte[] FolderKey) Create(string folderId, string password, string recoveryPublicKey)
    {
        byte[] folderKey = RandomNumberGenerator.GetBytes(32);
        string sealedKey = Base64Url.Encode(Ecies.Seal(Base64Url.Decode(recoveryPublicKey), folderKey, Aad.FolderKeySeal(folderId)));
        return (Relock(folderId, folderKey, password, sealedKey), folderKey);
    }

    /// <summary>The same folder key under a new password; the recovery copy stays.</summary>
    public static FolderLock Relock(string folderId, ReadOnlySpan<byte> folderKey, string password, string sealedFolderKey)
    {
        var kdf = KdfParams.NewDefault();
        byte[] kek = Primitives.DeriveKek(password, kdf);
        try
        {
            return new FolderLock(KdfParamsDto.From(kdf), Base64Url.Encode(Primitives.EnvelopeSeal(kek, folderKey, Aad.FolderKeyWrap(folderId))), sealedFolderKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>Opens with the folder password. Throws <see cref="DecryptException"/> if it is wrong.</summary>
    public static byte[] Open(string folderId, FolderLock folderLock, string password)
    {
        byte[] kek = Primitives.DeriveKek(password, folderLock.Kdf.ToParams());
        try
        {
            return Primitives.EnvelopeOpen(kek, Base64Url.Decode(folderLock.WrappedFolderKey), Aad.FolderKeyWrap(folderId));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>Opens with the recovery key (forgotten folder password, FR-LCK-05).</summary>
    public static byte[] OpenWithRecoveryKey(string userId, KeyBundle bundle, string recoveryKeyText, string folderId, FolderLock folderLock)
    {
        byte[] rkek = VaultKeys.DeriveRecoveryKek(RecoveryKeyCodec.Parse(recoveryKeyText));
        byte[]? priv = null;
        try
        {
            priv = Primitives.EnvelopeOpen(rkek, Base64Url.Decode(bundle.WrappedRecoveryPrivateKey), Aad.RecoveryPrivateWrap(userId));
            return Ecies.Open(priv, Base64Url.Decode(bundle.RecoveryPublicKey), Base64Url.Decode(folderLock.SealedFolderKey), Aad.FolderKeySeal(folderId));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rkek);
            if (priv is not null) CryptographicOperations.ZeroMemory(priv);
        }
    }

    /// <summary>A new recovery key for an open vault; every locked folder key is sealed to the new public key.</summary>
    public static NewRecoveryKey ReplaceRecoveryKey(string userId, ReadOnlySpan<byte> masterKey, IEnumerable<(string ItemId, byte[] FolderKey)> folderKeys)
    {
        byte[] recoveryKey = RandomNumberGenerator.GetBytes(32);
        byte[] rkek = VaultKeys.DeriveRecoveryKek(recoveryKey);
        using var pair = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var p = pair.ExportParameters(includePrivateParameters: true);
        byte[] publicRaw = Ecies.PublicRaw(p.Q);
        try
        {
            var sealedKeys = folderKeys
                .Select(f => (f.ItemId, Base64Url.Encode(Ecies.Seal(publicRaw, f.FolderKey, Aad.FolderKeySeal(f.ItemId)))))
                .ToList();
            return new NewRecoveryKey(
                Base64Url.Encode(Primitives.EnvelopeSeal(rkek, masterKey, Aad.MasterKeyRecoveryWrap(userId))),
                Base64Url.Encode(publicRaw),
                Base64Url.Encode(Primitives.EnvelopeSeal(rkek, p.D!, Aad.RecoveryPrivateWrap(userId))),
                sealedKeys,
                RecoveryKeyCodec.Format(recoveryKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rkek);
            CryptographicOperations.ZeroMemory(recoveryKey);
            CryptographicOperations.ZeroMemory(p.D);
        }
    }
}
