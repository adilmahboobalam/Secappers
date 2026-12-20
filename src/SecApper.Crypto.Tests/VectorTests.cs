// Checks the C# library against the shared test vectors (docs/design/crypto-test-vectors.json),
// which the TypeScript library (packages/crypto) must match too.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecApper.Crypto;

namespace SecApper.Crypto.Tests;

public class VectorTests
{
    private static readonly JsonElement V =
        JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "crypto-test-vectors.json"))).RootElement;

    private static JsonElement Vec(string name) => V.GetProperty("vectors").GetProperty(name);
    private static string S(JsonElement e, string name) => e.GetProperty(name).GetString()!;
    private static byte[] H(JsonElement e, string name) => Convert.FromHexString(S(e, name));
    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    private static KdfParams Kdf(byte[] salt)
    {
        var k = V.GetProperty("kdf");
        return new KdfParams("argon2id", 19, k.GetProperty("memoryKiB").GetInt32(), k.GetProperty("iterations").GetInt32(),
            k.GetProperty("parallelism").GetInt32(), Base64Url.Encode(salt));
    }

    [Fact]
    public void PassphraseKek_MatchesArgon2id()
    {
        var p = Vec("passphraseKek");
        Assert.Equal(S(p, "kek"), Hex(Primitives.DeriveKek(S(p, "passphrase"), Kdf(H(p, "salt")))));
    }

    [Fact]
    public void MasterKeyWrap_Matches()
    {
        var m = Vec("masterKeyWrap");
        var kek = H(Vec("passphraseKek"), "kek");
        Assert.Equal(S(m, "aad"), Hex(Aad.MasterKeyWrap(S(m, "userId"))));
        Assert.Equal(S(m, "wrappedMasterKey"),
            Hex(Primitives.EnvelopeSeal(kek, H(m, "masterKey"), Aad.MasterKeyWrap(S(m, "userId")), H(m, "nonce"))));
    }

    [Fact]
    public void RecoveryKey_DisplayAndWrappings_Match()
    {
        var r = Vec("recoveryKey");
        string userId = S(Vec("masterKeyWrap"), "userId");
        Assert.Equal(S(r, "displayed"), RecoveryKeyCodec.Format(H(r, "recoveryKey")));
        Assert.Equal(S(r, "recoveryKey"), Hex(RecoveryKeyCodec.Parse(S(r, "displayed"))));
        var rk = VaultKeys.DeriveRecoveryKek(H(r, "recoveryKey"));
        Assert.Equal(S(r, "recoveryKek"), Hex(rk));
        Assert.Equal(S(r, "wrappedMasterKeyRecovery"),
            Hex(Primitives.EnvelopeSeal(rk, H(Vec("masterKeyWrap"), "masterKey"), Aad.MasterKeyRecoveryWrap(userId), H(r, "masterKeyWrapNonce"))));
        Assert.Equal(S(r, "wrappedRecoveryPrivateKey"),
            Hex(Primitives.EnvelopeSeal(rk, H(r, "recoveryPrivateKey"), Aad.RecoveryPrivateWrap(userId), H(r, "privateKeyWrapNonce"))));
    }

    [Fact]
    public void Subkeys_Match()
    {
        var s = Vec("subkeys");
        var sk = Subkeys.Derive(H(s, "masterKey"));
        Assert.Equal(S(s, "fileKeyWrapKey"), Hex(sk.FileKeyWrapKey));
        Assert.Equal(S(s, "metadataKey"), Hex(sk.MetadataKey));
        Assert.Equal(S(s, "dedupKey"), Hex(sk.DedupKey));
    }

    [Fact]
    public void EncryptedName_Matches()
    {
        var m = Vec("metadata");
        var key = H(Vec("subkeys"), "metadataKey");
        Assert.Equal(S(m, "encryptedName"),
            Hex(Primitives.EnvelopeSeal(key, Encoding.UTF8.GetBytes(S(m, "plaintext")), Aad.Metadata(S(m, "itemId")), H(m, "nonce"))));
        Assert.Equal(S(m, "plaintext"), FileCrypto.DecryptName(key, S(m, "itemId"), S(m, "encryptedNameBase64url")));
    }

    [Fact]
    public void FileKeyWrap_Matches()
    {
        var f = Vec("fileKeyWrap");
        var key = H(Vec("subkeys"), "fileKeyWrapKey");
        var sealedKey = Primitives.EnvelopeSeal(key, H(f, "fileKey"), Aad.FileKey(S(f, "versionId")), H(f, "nonce"));
        Assert.Equal(S(f, "wrappedFileKey"), Hex(sealedKey));
        Assert.Equal(S(f, "fileKey"), Hex(FileCrypto.UnwrapFileKey(key, S(f, "versionId"), Base64Url.Encode(sealedKey))));
    }

    [Fact]
    public void Chunks_Match()
    {
        var c = Vec("chunks");
        foreach (var item in c.GetProperty("items").EnumerateArray())
        {
            int i = item.GetProperty("index").GetInt32();
            bool last = item.GetProperty("isLast").GetBoolean();
            Assert.Equal(S(item, "aad"), Hex(Aad.Chunk(S(c, "versionId"), i, last)));
            var sealedChunk = FileCrypto.EncryptChunk(H(c, "fileKey"), S(c, "versionId"), i, last, H(item, "plaintext"));
            Assert.Equal(S(item, "ciphertextAndTag"), Hex(sealedChunk));
            Assert.Equal(S(item, "plaintext"), Hex(FileCrypto.DecryptChunk(H(c, "fileKey"), S(c, "versionId"), i, last, sealedChunk)));
        }
    }

    [Fact]
    public void DedupHash_Matches()
    {
        var d = Vec("dedupHash");
        Assert.Equal(S(d, "hmacSha256"), Hex(Base64Url.Decode(FileCrypto.DedupHash(H(d, "dedupKey"), H(d, "plaintext")))));
    }

    [Fact]
    public void LockedFolder_KeyAndRecoverySeal_Match()
    {
        var l = Vec("lockedFolder");
        var folderKek = Primitives.DeriveKek(S(l, "folderPassword"), Kdf(H(l, "kdfSalt")));
        Assert.Equal(S(l, "folderKek"), Hex(folderKek));
        Assert.Equal(S(l, "wrappedFolderKey"),
            Hex(Primitives.EnvelopeSeal(folderKek, H(l, "folderKey"), Aad.FolderKeyWrap(S(l, "folderId")), H(l, "wrapNonce"))));
        Assert.Equal(S(l.GetProperty("folderSubkeys"), "metadataKey"), Hex(Subkeys.Derive(H(l, "folderKey")).MetadataKey));

        var seal = l.GetProperty("recoverySeal");
        var r = Vec("recoveryKey");
        var sealedVector = H(seal, "sealedFolderKey");
        // Opening the vector's sealed key with the recovery private key.
        Assert.Equal(S(l, "folderKey"),
            Hex(Ecies.Open(H(r, "recoveryPrivateKey"), H(r, "recoveryPublicKey"), sealedVector, Aad.FolderKeySeal(S(l, "folderId")))));
        // Sealing with the vector's ephemeral key gives the same bytes. Its public key is the first 65 bytes.
        var again = Ecies.Seal(H(seal, "recoveryPublicKey"), H(l, "folderKey"), Aad.FolderKeySeal(S(l, "folderId")),
            H(seal, "ephemeralPrivateKey"), sealedVector[..65], H(seal, "nonce"));
        Assert.Equal(Hex(sealedVector), Hex(again));
    }
}

public class FlowTests
{
    [Fact]
    public void Tampering_IsDetected()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        string v = Guid.NewGuid().ToString();
        var last = FileCrypto.EncryptChunk(key, v, 1, true, "end"u8);
        Assert.Throws<DecryptException>(() => FileCrypto.DecryptChunk(key, v, 0, true, last));
        Assert.Throws<DecryptException>(() => FileCrypto.DecryptChunk(key, v, 1, false, last));
        Assert.Throws<DecryptException>(() => FileCrypto.DecryptChunk(key, Guid.NewGuid().ToString(), 1, true, last));
        last[0] ^= 1;
        Assert.Throws<DecryptException>(() => FileCrypto.DecryptChunk(key, v, 1, true, last));
    }

    [Fact]
    public void RecoveryKey_WithTypo_IsRefused()
    {
        string shown = RecoveryKeyCodec.Format(RandomNumberGenerator.GetBytes(32));
        string typo = (shown[0] == 'A' ? 'B' : 'A') + shown[1..];
        Assert.Throws<FormatException>(() => RecoveryKeyCodec.Parse(typo));
        Assert.Equal(RecoveryKeyCodec.Parse(shown), RecoveryKeyCodec.Parse(shown.ToLowerInvariant().Replace('-', ' ')));
    }

    [Fact]
    public void Vault_CreateUnlockRecoverAndChangePassphrase()
    {
        const string user = "user-flow-test";
        var vault = VaultKeys.Create(user, "my long passphrase");
        Assert.Equal(14, vault.RecoveryKeyText.Split('-').Length);
        Assert.Equal(60, Base64Url.Decode(vault.Bundle.WrappedMasterKey).Length);
        Assert.Equal(65, Base64Url.Decode(vault.Bundle.RecoveryPublicKey).Length);

        Assert.Equal(vault.MasterKey, VaultKeys.UnlockWithPassphrase(user, vault.Bundle, "my long passphrase"));
        Assert.Throws<DecryptException>(() => VaultKeys.UnlockWithPassphrase(user, vault.Bundle, "wrong"));
        Assert.Throws<DecryptException>(() => VaultKeys.UnlockWithPassphrase("other-user", vault.Bundle, "my long passphrase"));
        Assert.Equal(vault.MasterKey, VaultKeys.UnlockWithRecoveryKey(user, vault.Bundle, vault.RecoveryKeyText));

        var (kdf, wrapped) = VaultKeys.RewrapMasterKey(user, vault.MasterKey, "new passphrase");
        var bundle2 = vault.Bundle with { Kdf = KdfParamsDto.From(kdf), WrappedMasterKey = wrapped };
        Assert.Equal(vault.MasterKey, VaultKeys.UnlockWithPassphrase(user, bundle2, "new passphrase"));

        // The recovery key pair works: seal to it, open with the unwrapped private key.
        var rk = VaultKeys.DeriveRecoveryKek(RecoveryKeyCodec.Parse(vault.RecoveryKeyText));
        var priv = Primitives.EnvelopeOpen(rk, Base64Url.Decode(vault.Bundle.WrappedRecoveryPrivateKey), Aad.RecoveryPrivateWrap(user));
        var pub = Base64Url.Decode(vault.Bundle.RecoveryPublicKey);
        var sealedKey = Ecies.Seal(pub, "folder key 32 bytes long........"u8, "aad"u8);
        Assert.Equal(125, sealedKey.Length);
        Assert.Equal("folder key 32 bytes long........"u8.ToArray(), Ecies.Open(priv, pub, sealedKey, "aad"u8));
    }

    [Fact]
    public async Task FileStream_EncryptsAndDecrypts()
    {
        var data = RandomNumberGenerator.GetBytes(FileCrypto.ChunkSize + 123);
        var key = FileCrypto.NewFileKey();
        string v = Guid.NewGuid().ToString();
        var dedupKey = RandomNumberGenerator.GetBytes(32);
        using var dedup = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, dedupKey);
        var chunks = new List<byte[]>();
        await foreach (var (_, c) in FileCrypto.EncryptStreamAsync(new MemoryStream(data), data.Length, key, v, dedup))
            chunks.Add(c);
        Assert.Equal(2, chunks.Count);
        Assert.Equal(123 + 16, chunks[1].Length);
        Assert.Equal(FileCrypto.DedupHash(dedupKey, data), Base64Url.Encode(dedup.GetHashAndReset()));
        var back = chunks.SelectMany((c, i) => FileCrypto.DecryptChunk(key, v, i, i == chunks.Count - 1, c)).ToArray();
        Assert.Equal(data, back);
    }

    [Fact]
    public void Names_RoundTrip()
    {
        var sk = Subkeys.Derive(RandomNumberGenerator.GetBytes(32));
        string id = Guid.NewGuid().ToString();
        Assert.Equal("Résumé.docx", FileCrypto.DecryptName(sk.MetadataKey, id, FileCrypto.EncryptName(sk.MetadataKey, id, "Résumé.docx")));
    }
}
