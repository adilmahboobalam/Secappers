using System.Text.Json;

namespace SecApper.Cloud;

// The vault locks itself after a time without use (FR-VLT-08): 1 to 120 minutes, default 15.
// Use is reported by the app's screens. Choosing "Keep the vault unlocked on this PC" at unlock
// turns this off for that PC until the vault is locked by hand.
public sealed partial class CloudService
{
    public const int DefaultAutoLockMinutes = 15;

    private long _lastUseTicks = DateTime.UtcNow.Ticks;
    private int? _autoLockMinutes;

    /// <summary>The time without use after which the vault locks itself.</summary>
    public int AutoLockMinutes
    {
        get => _autoLockMinutes ??= LoadAutoLockMinutes();
        set
        {
            int m = Math.Clamp(value, 1, 120);
            _autoLockMinutes = m;
            SavePreference("autoLockMinutes", m);
        }
    }

    /// <summary>The user did something in the app: the idle time starts again.</summary>
    public void NoteUse() => Interlocked.Exchange(ref _lastUseTicks, DateTime.UtcNow.Ticks);

    /// <summary>Locks the vault if it has not been used for <see cref="AutoLockMinutes"/>. Returns true if it locked.</summary>
    public bool LockIfIdle(DateTime? now = null)
    {
        if (!IsUnlocked || _session?.RememberedMasterKey is not null) return false;
        var idle = (now ?? DateTime.UtcNow) - new DateTime(Interlocked.Read(ref _lastUseTicks), DateTimeKind.Utc);
        if (idle < TimeSpan.FromMinutes(AutoLockMinutes)) return false;
        LockVault();
        return true;
    }

    private static string PreferencesFile => Path.Combine(CloudSettings.DataDirectory, "preferences.json");

    private static int LoadAutoLockMinutes()
    {
        try
        {
            if (File.Exists(PreferencesFile))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(PreferencesFile));
                if (doc.RootElement.TryGetProperty("autoLockMinutes", out var m) && m.TryGetInt32(out int v)) return Math.Clamp(v, 1, 120);
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // A broken file falls back to the default.
        }
        return DefaultAutoLockMinutes;
    }

    private static void SavePreference(string name, int value)
    {
        try
        {
            var prefs = new Dictionary<string, JsonElement>();
            if (File.Exists(PreferencesFile))
            {
                try { prefs = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(File.ReadAllText(PreferencesFile)) ?? prefs; }
                catch (JsonException) { }
            }
            prefs[name] = JsonSerializer.SerializeToElement(value);
            Directory.CreateDirectory(CloudSettings.DataDirectory);
            File.WriteAllText(PreferencesFile, JsonSerializer.Serialize(prefs));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Kept for this run only.
        }
    }
}
