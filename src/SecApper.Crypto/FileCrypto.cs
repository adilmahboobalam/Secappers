// Names, file keys and content chunks (spec section 5).
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace SecApper.Crypto;

public static class FileCrypto
{
    public const int ChunkSize = 4 * 1024 * 1024;
    public const int TagSize = 16;

    public static int ChunkCountFor(long size) => (int)Math.Max(1, (size + ChunkSize - 1) / ChunkSize);

    public static string EncryptName(ReadOnlySpan<byte> metadataKey, string itemId, string name) =>
        Base64Url.Encode(Primitives.EnvelopeSeal(metadataKey, Encoding.UTF8.GetBytes(name.Normalize(NormalizationForm.FormC)), Aad.Metadata(itemId)));

    public static string DecryptName(ReadOnlySpan<byte> metadataKey, string itemId, string encName)
    {
        byte[] plain = Primitives.EnvelopeOpen(metadataKey, Base64Url.Decode(encName), Aad.Metadata(itemId));
        try
        {
            return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(plain);
        }
        catch (DecoderFallbackException)
        {
            throw new DecryptException("The name is not valid text.");
        }
    }

    public static byte[] NewFileKey() => RandomNumberGenerator.GetBytes(32);

    public static string WrapFileKey(ReadOnlySpan<byte> fileKeyWrapKey, string versionId, ReadOnlySpan<byte> fileKey) =>
        Base64Url.Encode(Primitives.EnvelopeSeal(fileKeyWrapKey, fileKey, Aad.FileKey(versionId)));

    public static byte[] UnwrapFileKey(ReadOnlySpan<byte> fileKeyWrapKey, string versionId, string wrapped) =>
        Primitives.EnvelopeOpen(fileKeyWrapKey, Base64Url.Decode(wrapped), Aad.FileKey(versionId));

    private static byte[] ChunkNonce(int index)
    {
        var nonce = new byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), (ulong)index);
        return nonce;
    }

    public static byte[] EncryptChunk(ReadOnlySpan<byte> fileKey, string versionId, int index, bool isLast, ReadOnlySpan<byte> plaintext) =>
        Primitives.GcmSeal(fileKey, ChunkNonce(index), plaintext, Aad.Chunk(versionId, index, isLast));

    public static byte[] DecryptChunk(ReadOnlySpan<byte> fileKey, string versionId, int index, bool isLast, ReadOnlySpan<byte> sealedChunk) =>
        Primitives.GcmOpen(fileKey, ChunkNonce(index), sealedChunk, Aad.Chunk(versionId, index, isLast));

    public static string DedupHash(ReadOnlySpan<byte> dedupKey, ReadOnlySpan<byte> plaintext) =>
        Base64Url.Encode(Primitives.HmacSha256(dedupKey, plaintext));

    /// <summary>
    /// Reads a file chunk by chunk, encrypting each one and computing the duplicate-detection hash.
    /// </summary>
    public static async IAsyncEnumerable<(int Index, byte[] Sealed)> EncryptStreamAsync(
        Stream input, long size, byte[] fileKey, string versionId, IncrementalHash? dedup = null,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
    {
        int count = ChunkCountFor(size);
        var buffer = new byte[ChunkSize];
        for (int i = 0; i < count; i++)
        {
            int want = (int)Math.Min(ChunkSize, size - (long)i * ChunkSize);
            await input.ReadExactlyAsync(buffer.AsMemory(0, want), ct);
            dedup?.AppendData(buffer, 0, want);
            yield return (i, EncryptChunk(fileKey, versionId, i, i == count - 1, buffer.AsSpan(0, want)));
        }
        CryptographicOperations.ZeroMemory(buffer);
    }
}
