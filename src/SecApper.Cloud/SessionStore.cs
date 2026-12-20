using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecApper.Cloud;

/// <summary>What the app remembers between runs. Stored encrypted with Windows DPAPI for this user.</summary>
public sealed class Session
{
    public string UserId { get; set; } = "";
    public string Email { get; set; } = "";
    public string? RefreshToken { get; set; }
    public string? IdToken { get; set; }
    public DateTimeOffset IdTokenExpiresAt { get; set; }
    public string? DeviceId { get; set; }
    /// <summary>Master key kept only when the user ticks "Keep the vault unlocked on this PC".</summary>
    public string? RememberedMasterKey { get; set; }
}

public interface ISessionStore
{
    Session? Load();
    void Save(Session session);
    void Clear();
}

/// <summary>
/// DPAPI (CurrentUser) file store, spec section 9: other Windows users and other PCs cannot read it.
/// </summary>
public sealed class DpapiSessionStore : ISessionStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("SecApper.Cloud.Session.v1");
    private readonly string _path;

    public DpapiSessionStore(string? directory = null)
    {
        string dir = directory ?? CloudSettings.DataDirectory;
        Directory.CreateDirectory(dir);
        _path = Path.Combine(dir, "session.dat");
    }

    public Session? Load()
    {
        if (!File.Exists(_path)) return null;
        try
        {
            byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(_path), Entropy, DataProtectionScope.CurrentUser);
            try
            {
                return JsonSerializer.Deserialize<Session>(plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            return null; // copied from another account or PC, or damaged: sign in again
        }
    }

    public void Save(Session session)
    {
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(session);
        try
        {
            byte[] protectedBytes = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
            string tmp = _path + ".tmp";
            File.WriteAllBytes(tmp, protectedBytes);
            File.Move(tmp, _path, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public void Clear()
    {
        if (File.Exists(_path)) File.Delete(_path);
    }
}

/// <summary>For tests.</summary>
public sealed class MemorySessionStore : ISessionStore
{
    private string? _json;
    public Session? Load() => _json is null ? null : JsonSerializer.Deserialize<Session>(_json);
    public void Save(Session session) => _json = JsonSerializer.Serialize(session);
    public void Clear() => _json = null;
}
