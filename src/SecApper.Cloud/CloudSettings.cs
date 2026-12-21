using System.Text.Json;

namespace SecApper.Cloud;

/// <summary>
/// Where the Secapper API is and how to sign in. Read from environment variables first, then
/// %LOCALAPPDATA%\SecApper\Cloud\settings.json. Without a Firebase API key the app uses the
/// server's development sign-in (only available when the server runs with AUTH_MODE=dev).
/// </summary>
/// <param name="GoogleClientId">OAuth client of type "Desktop app" from Google Cloud: turns on Sign in with Google (FR-ACC-02).</param>
/// <param name="GoogleClientSecret">That client's secret. Google issues one for desktop clients; it is not secret in an installed app.</param>
public sealed record CloudSettings(string ApiBaseUrl, string? FirebaseApiKey, string? GoogleClientId = null, string? GoogleClientSecret = null)
{
    /// <summary>Google sign-in needs Firebase and a desktop OAuth client.</summary>
    public bool UsesGoogle => UsesFirebase && !string.IsNullOrWhiteSpace(GoogleClientId);

    public const string DefaultApiUrl = "http://localhost:8080";

    public bool UsesFirebase => !string.IsNullOrWhiteSpace(FirebaseApiKey);

    public static string DataDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecApper", "Cloud");

    public static CloudSettings Load()
    {
        string? url = Environment.GetEnvironmentVariable("SECAPPER_API_URL");
        string? key = Environment.GetEnvironmentVariable("SECAPPER_FIREBASE_API_KEY");
        string? googleId = Environment.GetEnvironmentVariable("SECAPPER_GOOGLE_CLIENT_ID");
        string? googleSecret = Environment.GetEnvironmentVariable("SECAPPER_GOOGLE_CLIENT_SECRET");

        string file = Path.Combine(DataDirectory, "settings.json");
        if (File.Exists(file))
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(file));
                var root = doc.RootElement;
                if (url is null && root.TryGetProperty("apiUrl", out var u)) url = u.GetString();
                if (key is null && root.TryGetProperty("firebaseApiKey", out var k)) key = k.GetString();
                if (googleId is null && root.TryGetProperty("googleClientId", out var g)) googleId = g.GetString();
                if (googleSecret is null && root.TryGetProperty("googleClientSecret", out var gs)) googleSecret = gs.GetString();
            }
            catch (JsonException)
            {
                // A broken settings file falls back to the defaults.
            }
        }
        static string? Clean(string? v) => string.IsNullOrWhiteSpace(v) ? null : v.Trim();
        return new CloudSettings((url ?? DefaultApiUrl).TrimEnd('/'), Clean(key), Clean(googleId), Clean(googleSecret));
    }
}
