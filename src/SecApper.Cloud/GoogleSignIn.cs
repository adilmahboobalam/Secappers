// Sign in with Google on Windows (FR-ACC-02): the OAuth flow for installed apps (RFC 8252).
// The system browser opens Google's sign-in page; Google sends the browser back to a one-time
// port on 127.0.0.1, where this app receives the code and exchanges it, with PKCE, for an ID token.
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecApper.Cloud;

public static class GoogleSignIn
{
    /// <summary>Opens the browser, waits for the user to sign in (up to 5 minutes) and returns Google's ID token.</summary>
    public static async Task<string> GetIdTokenAsync(HttpClient http, CloudSettings settings, Action<string>? openBrowser = null, CancellationToken ct = default)
    {
        if (!settings.UsesGoogle) throw new AuthException("Sign in with Google is not set up in this copy of Secapper.", "not_available");

        string verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        string challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        string state = Base64Url(RandomNumberGenerator.GetBytes(16));
        int port = FreePort();
        string redirect = $"http://127.0.0.1:{port}/";

        using var listener = new HttpListener();
        listener.Prefixes.Add(redirect);
        listener.Start();

        string url = "https://accounts.google.com/o/oauth2/v2/auth?" + string.Join("&",
            $"client_id={Uri.EscapeDataString(settings.GoogleClientId!)}",
            $"redirect_uri={Uri.EscapeDataString(redirect)}",
            "response_type=code",
            "scope=openid%20email%20profile",
            $"code_challenge={challenge}",
            "code_challenge_method=S256",
            $"state={state}",
            "prompt=select_account");
        (openBrowser ?? (u => Process.Start(new ProcessStartInfo(u) { UseShellExecute = true })))(url);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(5));
        HttpListenerContext ctx;
        try
        {
            ctx = await listener.GetContextAsync().WaitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            throw new AuthException("Google sign-in took too long. Try again.", "google_timeout");
        }

        var query = System.Web.HttpUtility.ParseQueryString(ctx.Request.Url?.Query ?? "");
        bool ok = query["state"] == state && query["code"] is { Length: > 0 };
        byte[] page = Encoding.UTF8.GetBytes(ok
            ? "<!doctype html><meta charset=utf-8><title>Secapper</title><body style=\"font-family:sans-serif;padding:40px\"><h2>Signed in</h2><p>You can close this tab and go back to Secapper.</p>"
            : "<!doctype html><meta charset=utf-8><title>Secapper</title><body style=\"font-family:sans-serif;padding:40px\"><h2>Sign-in was not completed</h2><p>Go back to Secapper and try again.</p>");
        ctx.Response.ContentType = "text/html; charset=utf-8";
        await ctx.Response.OutputStream.WriteAsync(page, ct);
        ctx.Response.Close();
        if (!ok)
        {
            throw new AuthException(query["error"] == "access_denied" ? "Google sign-in was cancelled." : "Google sign-in failed. Try again.", "google_failed");
        }

        var form = new Dictionary<string, string>
        {
            ["code"] = query["code"]!,
            ["client_id"] = settings.GoogleClientId!,
            ["code_verifier"] = verifier,
            ["redirect_uri"] = redirect,
            ["grant_type"] = "authorization_code",
        };
        if (settings.GoogleClientSecret is { } secret) form["client_secret"] = secret;
        using var res = await http.PostAsync("https://oauth2.googleapis.com/token", new FormUrlEncodedContent(form), ct);
        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
        if (!res.IsSuccessStatusCode || !doc.RootElement.TryGetProperty("id_token", out var idToken))
            throw new AuthException("Google did not accept the sign-in. Try again.", "google_failed");
        return idToken.GetString()!;
    }

    private static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private static string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
