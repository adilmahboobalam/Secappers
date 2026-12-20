using System.Text.Json;

namespace SecApper.Cloud;

/// <summary>
/// Where the Secapper API is and how to sign in. Read from environment variables first, then
/// %LOCALAPPDATA%\SecApper\Cloud\settings.json. Without a Firebase API key the app uses the
/// server's development sign-in (only available when the server runs with AUTH_MODE=dev).
/// </summary>
public sealed record CloudSettings(string ApiBaseUrl, string? FirebaseApiKey)
{
    public const string DefaultApiUrl = "http://localhost:8080";

    public bool UsesFirebase => !string.IsNullOrWhiteSpace(FirebaseApiKey);

    public static string DataDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecApper", "Cloud");

    public static CloudSettings Load()
    {
        string? url = Environment.GetEnvironmentVariable("SECAPPER_API_URL");
        string? key = Environment.GetEnvironmentVariable("SECAPPER_FIREBASE_API_KEY");

        string file = Path.Combine(DataDirectory, "settings.json");
        if (File.Exists(file))
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(file));
                var root = doc.RootElement;
                if (url is null && root.TryGetProperty("apiUrl", out var u)) url = u.GetString();
                if (key is null && root.TryGetProperty("firebaseApiKey", out var k)) key = k.GetString();
            }
            catch (JsonException)
            {
                // A broken settings file falls back to the defaults.
            }
        }
        return new CloudSettings((url ?? DefaultApiUrl).TrimEnd('/'), string.IsNullOrWhiteSpace(key) ? null : key);
    }
}
