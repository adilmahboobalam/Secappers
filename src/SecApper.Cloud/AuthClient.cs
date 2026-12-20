using System.Net.Http.Json;
using System.Text.Json;

namespace SecApper.Cloud;

public sealed record AuthResult(string UserId, string Email, string IdToken, string? RefreshToken, DateTimeOffset ExpiresAt);

/// <summary>A sign-in problem to show to the user as it is.</summary>
public sealed class AuthException(string message, string code) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>
/// Signs in with Firebase Authentication (REST API), or with the server's development sign-in
/// when no Firebase API key is configured.
/// </summary>
public sealed class AuthClient(HttpClient http, CloudSettings settings)
{
    private const string IdentityToolkit = "https://identitytoolkit.googleapis.com/v1/accounts";
    private const string SecureToken = "https://securetoken.googleapis.com/v1/token";

    public Task<AuthResult> SignUpAsync(string email, string password, CancellationToken ct = default) =>
        settings.UsesFirebase ? FirebasePasswordAsync("signUp", email, password, ct) : DevSignInAsync(email, ct);

    public Task<AuthResult> SignInAsync(string email, string password, CancellationToken ct = default) =>
        settings.UsesFirebase ? FirebasePasswordAsync("signInWithPassword", email, password, ct) : DevSignInAsync(email, ct);

    /// <summary>Asks Firebase to email a verification link. Nothing to do in development mode.</summary>
    public async Task SendEmailVerificationAsync(string idToken, CancellationToken ct = default)
    {
        if (!settings.UsesFirebase) return;
        using var res = await http.PostAsJsonAsync($"{IdentityToolkit}:sendOobCode?key={settings.FirebaseApiKey}",
            new { requestType = "VERIFY_EMAIL", idToken }, ct);
        await EnsureFirebaseOkAsync(res, ct);
    }

    public async Task SendPasswordResetAsync(string email, CancellationToken ct = default)
    {
        if (!settings.UsesFirebase) throw new AuthException("Password reset needs Firebase sign-in.", "not_available");
        using var res = await http.PostAsJsonAsync($"{IdentityToolkit}:sendOobCode?key={settings.FirebaseApiKey}",
            new { requestType = "PASSWORD_RESET", email }, ct);
        await EnsureFirebaseOkAsync(res, ct);
    }

    /// <summary>A fresh ID token. Firebase uses the refresh token; development mode signs in again by email.</summary>
    public async Task<AuthResult> RefreshAsync(Session session, CancellationToken ct = default)
    {
        if (!settings.UsesFirebase) return await DevSignInAsync(session.Email, ct);
        if (session.RefreshToken is null) throw new AuthException("Sign in again.", "unauthenticated");

        using var res = await http.PostAsync($"{SecureToken}?key={settings.FirebaseApiKey}", new FormUrlEncodedContent(
            new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = session.RefreshToken }), ct);
        var body = await EnsureFirebaseOkAsync(res, ct);
        return new AuthResult(
            body.GetProperty("user_id").GetString()!,
            session.Email,
            body.GetProperty("id_token").GetString()!,
            body.GetProperty("refresh_token").GetString(),
            DateTimeOffset.UtcNow.AddSeconds(int.Parse(body.GetProperty("expires_in").GetString()!) - 60));
    }

    private async Task<AuthResult> FirebasePasswordAsync(string op, string email, string password, CancellationToken ct)
    {
        using var res = await http.PostAsJsonAsync($"{IdentityToolkit}:{op}?key={settings.FirebaseApiKey}",
            new { email, password, returnSecureToken = true }, ct);
        var body = await EnsureFirebaseOkAsync(res, ct);
        return new AuthResult(
            body.GetProperty("localId").GetString()!,
            body.GetProperty("email").GetString()!,
            body.GetProperty("idToken").GetString()!,
            body.GetProperty("refreshToken").GetString(),
            DateTimeOffset.UtcNow.AddSeconds(int.Parse(body.GetProperty("expiresIn").GetString()!) - 60));
    }

    private async Task<AuthResult> DevSignInAsync(string email, CancellationToken ct)
    {
        HttpResponseMessage res;
        try
        {
            res = await http.PostAsJsonAsync($"{settings.ApiBaseUrl}/v1/dev/sign-in", new { email }, ct);
        }
        catch (HttpRequestException)
        {
            throw new AuthException($"Cannot reach the Secapper server at {settings.ApiBaseUrl}.", "offline");
        }
        using (res)
        {
            if (res.StatusCode == System.Net.HttpStatusCode.NotFound)
                throw new AuthException("This server needs Firebase sign-in. Add the Firebase API key in settings.", "firebase_required");
            if (!res.IsSuccessStatusCode) throw new AuthException("Enter a valid email address.", "invalid_email");
            var body = await res.Content.ReadFromJsonAsync<JsonElement>(ct);
            return new AuthResult(
                body.GetProperty("uid").GetString()!,
                body.GetProperty("email").GetString()!,
                body.GetProperty("idToken").GetString()!,
                null,
                DateTimeOffset.UtcNow.AddSeconds(body.GetProperty("expiresIn").GetInt32() - 60));
        }
    }

    private static async Task<JsonElement> EnsureFirebaseOkAsync(HttpResponseMessage res, CancellationToken ct)
    {
        var body = await res.Content.ReadFromJsonAsync<JsonElement>(ct);
        if (res.IsSuccessStatusCode) return body;
        string code = body.TryGetProperty("error", out var e) && e.TryGetProperty("message", out var m) ? m.GetString() ?? "" : "";
        throw new AuthException(code.Split(' ')[0] switch
        {
            "EMAIL_EXISTS" => "An account with this email already exists. Sign in instead.",
            "EMAIL_NOT_FOUND" or "INVALID_PASSWORD" or "INVALID_LOGIN_CREDENTIALS" => "Wrong email or password.",
            "USER_DISABLED" => "This account has been disabled.",
            "TOO_MANY_ATTEMPTS_TRY_LATER" => "Too many attempts. Wait a few minutes and try again.",
            "WEAK_PASSWORD" => "Choose a longer password (at least 8 characters).",
            "INVALID_EMAIL" => "Enter a valid email address.",
            "TOKEN_EXPIRED" or "INVALID_REFRESH_TOKEN" or "USER_NOT_FOUND" => "Sign in again.",
            _ => "Sign-in failed. Try again.",
        }, code);
    }
}
