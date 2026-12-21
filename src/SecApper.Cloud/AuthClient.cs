using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

namespace SecApper.Cloud;

public sealed record AuthResult(string UserId, string Email, string IdToken, string? RefreshToken, DateTimeOffset ExpiresAt);

/// <summary>The password was right; the account needs the code from an authenticator app next.</summary>
public sealed record PendingMfa(string Credential, string EnrollmentId, string Email);

/// <summary>The first sign-in step: either signed in, or waiting for the second step.</summary>
public sealed record SignInStep(AuthResult? Result, PendingMfa? Pending);

/// <summary>Started TOTP enrolment: the key to show and the session to finish it with.</summary>
public sealed record TotpEnrollment(string SecretKey, string SessionInfo, int CodeLength, int PeriodSeconds);

/// <summary>A sign-in problem to show to the user as it is.</summary>
public sealed class AuthException(string message, string code) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>
/// Signs in with Firebase Authentication (REST API), or with the server's development sign-in
/// when no Firebase API key is configured. Both support TOTP two-step sign-in (FR-ACC-04).
/// </summary>
public sealed class AuthClient(HttpClient http, CloudSettings settings)
{
    private const string IdentityToolkit = "https://identitytoolkit.googleapis.com/v1/accounts";
    private const string IdentityToolkitV2 = "https://identitytoolkit.googleapis.com/v2/accounts";
    private const string SecureToken = "https://securetoken.googleapis.com/v1/token";

    public async Task<AuthResult> SignUpAsync(string email, string password, CancellationToken ct = default)
    {
        if (!settings.UsesFirebase) return Done(await DevSignInAsync(email, ct));
        using var res = await http.PostAsJsonAsync($"{IdentityToolkit}:signUp?key={settings.FirebaseApiKey}",
            new { email, password, returnSecureToken = true }, ct);
        return FromFirebase(await EnsureFirebaseOkAsync(res, ct));
    }

    /// <summary>The password step. With two-step sign-in on, the result is pending until FinishMfaSignInAsync.</summary>
    public async Task<SignInStep> SignInAsync(string email, string password, CancellationToken ct = default)
    {
        JsonElement body;
        if (settings.UsesFirebase)
        {
            using var res = await http.PostAsJsonAsync($"{IdentityToolkit}:signInWithPassword?key={settings.FirebaseApiKey}",
                new { email, password, returnSecureToken = true }, ct);
            body = await EnsureFirebaseOkAsync(res, ct);
        }
        else
        {
            body = await DevSignInAsync(email, ct);
        }

        if (body.TryGetProperty("mfaPendingCredential", out var pending) && pending.GetString() is { Length: > 0 } credential)
        {
            string? enrollmentId = null;
            if (body.TryGetProperty("mfaInfo", out var info) && info.ValueKind == JsonValueKind.Array)
            {
                var factors = info.EnumerateArray().ToList();
                var totp = factors.FirstOrDefault(f => f.TryGetProperty("totpInfo", out _));
                if (totp.ValueKind == JsonValueKind.Undefined && factors.Count > 0) totp = factors[0];
                if (totp.ValueKind == JsonValueKind.Object) enrollmentId = totp.GetProperty("mfaEnrollmentId").GetString();
            }
            if (enrollmentId is null) throw new AuthException("This account uses a second step this app does not support.", "mfa_unsupported");
            return new SignInStep(null, new PendingMfa(credential, enrollmentId, email));
        }
        return new SignInStep(settings.UsesFirebase ? FromFirebase(body) : Done(body), null);
    }

    /// <summary>
    /// Signs in to Firebase with a Google ID token (FR-ACC-02). A new Google user gets a Secapper
    /// account the same way as with email; two-step sign-in applies as usual.
    /// </summary>
    public async Task<SignInStep> SignInWithGoogleAsync(string googleIdToken, CancellationToken ct = default)
    {
        if (!settings.UsesFirebase) throw new AuthException("Google sign-in needs Firebase sign-in to be set up.", "not_available");
        using var res = await http.PostAsJsonAsync($"{IdentityToolkit}:signInWithIdp?key={settings.FirebaseApiKey}", new
        {
            postBody = $"id_token={Uri.EscapeDataString(googleIdToken)}&providerId=google.com",
            requestUri = "http://localhost",
            returnSecureToken = true,
            returnIdpCredential = true,
        }, ct);
        var body = await EnsureFirebaseOkAsync(res, ct);
        string email = body.TryGetProperty("email", out var e) ? e.GetString() ?? "" : "";
        if (body.TryGetProperty("mfaPendingCredential", out var pending) && pending.GetString() is { Length: > 0 } credential)
        {
            var factor = body.GetProperty("mfaInfo").EnumerateArray().FirstOrDefault(f => f.TryGetProperty("totpInfo", out _));
            if (factor.ValueKind != JsonValueKind.Object) throw new AuthException("This account uses a second step this app does not support.", "mfa_unsupported");
            return new SignInStep(null, new PendingMfa(credential, factor.GetProperty("mfaEnrollmentId").GetString()!, email));
        }
        return new SignInStep(FromFirebase(body), null);
    }

    /// <summary>The second step: the code from the authenticator app.</summary>
    public async Task<AuthResult> FinishMfaSignInAsync(PendingMfa pending, string code, CancellationToken ct = default)
    {
        string c = CleanCode(code);
        if (!settings.UsesFirebase)
        {
            return Done(await DevAsync("/mfa/sign-in",
                new { mfaPendingCredential = pending.Credential, mfaEnrollmentId = pending.EnrollmentId, verificationCode = c }, null, ct));
        }
        using var res = await http.PostAsJsonAsync($"{IdentityToolkitV2}/mfaSignIn:finalize?key={settings.FirebaseApiKey}", new
        {
            mfaPendingCredential = pending.Credential,
            mfaEnrollmentId = pending.EnrollmentId,
            totpVerificationInfo = new { verificationCode = c },
        }, ct);
        return FromTokens(await EnsureFirebaseOkAsync(res, ct), pending.Email);
    }

    public async Task<TotpEnrollment> StartMfaEnrollmentAsync(string idToken, CancellationToken ct = default)
    {
        JsonElement body;
        if (settings.UsesFirebase)
        {
            using var res = await http.PostAsJsonAsync($"{IdentityToolkitV2}/mfaEnrollment:start?key={settings.FirebaseApiKey}",
                new { idToken, totpEnrollmentInfo = new { } }, ct);
            body = await EnsureFirebaseOkAsync(res, ct);
        }
        else
        {
            body = await DevAsync("/mfa/enroll/start", new { }, idToken, ct);
        }
        var info = body.GetProperty("totpSessionInfo");
        return new TotpEnrollment(
            info.GetProperty("sharedSecretKey").GetString()!,
            info.GetProperty("sessionInfo").GetString()!,
            info.TryGetProperty("verificationCodeLength", out var l) && l.TryGetInt32(out int len) ? len : 6,
            info.TryGetProperty("periodSec", out var p) && p.TryGetInt32(out int per) ? per : 30);
    }

    /// <summary>Finishes enrolment. Returns new tokens (the old ones may stop working).</summary>
    public async Task<AuthResult> FinishMfaEnrollmentAsync(string idToken, string email, string sessionInfo, string code, CancellationToken ct = default)
    {
        string c = CleanCode(code);
        if (!settings.UsesFirebase) return Done(await DevAsync("/mfa/enroll/finalize", new { sessionInfo, verificationCode = c }, idToken, ct));
        using var res = await http.PostAsJsonAsync($"{IdentityToolkitV2}/mfaEnrollment:finalize?key={settings.FirebaseApiKey}", new
        {
            idToken,
            displayName = "Authenticator app",
            totpVerificationInfo = new { sessionInfo, verificationCode = c },
        }, ct);
        return FromTokens(await EnsureFirebaseOkAsync(res, ct), email);
    }

    public async Task<AuthResult> WithdrawMfaAsync(string idToken, string email, string enrollmentId, CancellationToken ct = default)
    {
        if (!settings.UsesFirebase) return Done(await DevAsync("/mfa/withdraw", new { mfaEnrollmentId = enrollmentId }, idToken, ct));
        using var res = await http.PostAsJsonAsync($"{IdentityToolkitV2}/mfaEnrollment:withdraw?key={settings.FirebaseApiKey}",
            new { idToken, mfaEnrollmentId = enrollmentId }, ct);
        return FromTokens(await EnsureFirebaseOkAsync(res, ct), email);
    }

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

    /// <summary>A fresh ID token from the refresh token (no second step needed).</summary>
    public async Task<AuthResult> RefreshAsync(Session session, CancellationToken ct = default)
    {
        if (!settings.UsesFirebase)
        {
            if (session.RefreshToken is null)
            {
                var body = await DevSignInAsync(session.Email, ct);
                if (body.TryGetProperty("mfaPendingCredential", out _)) throw new AuthException("Sign in again.", "unauthenticated");
                return Done(body);
            }
            try
            {
                return Done(await DevAsync("/refresh", new { refreshToken = session.RefreshToken }, null, ct));
            }
            catch (AuthException ex) when (ex.Code is "unauthenticated" or "validation_failed")
            {
                throw new AuthException("Sign in again.", "unauthenticated");
            }
        }
        if (session.RefreshToken is null) throw new AuthException("Sign in again.", "unauthenticated");

        using var res = await http.PostAsync($"{SecureToken}?key={settings.FirebaseApiKey}", new FormUrlEncodedContent(
            new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = session.RefreshToken }), ct);
        var b = await EnsureFirebaseOkAsync(res, ct);
        return new AuthResult(
            b.GetProperty("user_id").GetString()!,
            session.Email,
            b.GetProperty("id_token").GetString()!,
            b.GetProperty("refresh_token").GetString(),
            DateTimeOffset.UtcNow.AddSeconds(int.Parse(b.GetProperty("expires_in").GetString()!) - 60));
    }

    // ---- Helpers ----------------------------------------------------------------------

    private static string CleanCode(string code)
    {
        string c = new(code.Where(ch => !char.IsWhiteSpace(ch)).ToArray());
        if (c.Length is < 6 or > 8 || !c.All(char.IsAsciiDigit))
            throw new AuthException("Enter the 6-digit code from your authenticator app.", "invalid_code");
        return c;
    }

    private static AuthResult FromFirebase(JsonElement body) => new(
        body.GetProperty("localId").GetString()!,
        body.GetProperty("email").GetString()!,
        body.GetProperty("idToken").GetString()!,
        body.GetProperty("refreshToken").GetString(),
        DateTimeOffset.UtcNow.AddSeconds(int.Parse(body.GetProperty("expiresIn").GetString()!) - 60));

    /// <summary>Tokens from an MFA step: the user and expiry are read from the ID token's claims.</summary>
    private static AuthResult FromTokens(JsonElement body, string email)
    {
        string idToken = body.GetProperty("idToken").GetString()!;
        var claims = Claims(idToken);
        string uid = claims.TryGetProperty("user_id", out var u) ? u.GetString()! : claims.GetProperty("sub").GetString()!;
        long exp = claims.TryGetProperty("exp", out var e) ? e.GetInt64() : DateTimeOffset.UtcNow.AddMinutes(50).ToUnixTimeSeconds();
        return new AuthResult(uid, claims.TryGetProperty("email", out var m) ? m.GetString() ?? email : email, idToken,
            body.TryGetProperty("refreshToken", out var r) ? r.GetString() : null,
            DateTimeOffset.FromUnixTimeSeconds(exp).AddSeconds(-60));
    }

    /// <summary>Claims of a JWT, read without checking it (the server checks it).</summary>
    private static JsonElement Claims(string jwt)
    {
        string part = jwt.Split('.')[1].Replace('-', '+').Replace('_', '/');
        part = part.PadRight(part.Length + (4 - part.Length % 4) % 4, '=');
        return JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(part))).RootElement.Clone();
    }

    /// <summary>A development sign-in answer with tokens.</summary>
    private static AuthResult Done(JsonElement body) => new(
        body.GetProperty("uid").GetString()!,
        body.GetProperty("email").GetString()!,
        body.GetProperty("idToken").GetString()!,
        body.TryGetProperty("refreshToken", out var r) ? r.GetString() : null,
        DateTimeOffset.UtcNow.AddSeconds(body.GetProperty("expiresIn").GetInt32() - 60));

    private async Task<JsonElement> DevSignInAsync(string email, CancellationToken ct)
    {
        try
        {
            return await DevAsync("/sign-in", new { email }, null, ct);
        }
        catch (AuthException ex) when (ex.Code == "validation_failed")
        {
            throw new AuthException("Enter a valid email address.", "invalid_email");
        }
    }

    /// <summary>The development server's copy of the Firebase sign-in steps (AUTH_MODE=dev).</summary>
    private async Task<JsonElement> DevAsync(string path, object body, string? idToken, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{settings.ApiBaseUrl}/v1/dev{path}") { Content = JsonContent.Create(body) };
        if (idToken is not null) req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", idToken);
        HttpResponseMessage res;
        try
        {
            res = await http.SendAsync(req, ct);
        }
        catch (HttpRequestException)
        {
            throw new AuthException($"Cannot reach the Secapper server at {settings.ApiBaseUrl}.", "offline");
        }
        using (res)
        {
            if (res.StatusCode == System.Net.HttpStatusCode.NotFound && path == "/sign-in")
                throw new AuthException("This server needs Firebase sign-in. Add the Firebase API key in settings.", "firebase_required");
            string text = await res.Content.ReadAsStringAsync(ct);
            var json = string.IsNullOrWhiteSpace(text) ? default : JsonDocument.Parse(text).RootElement.Clone();
            if (res.IsSuccessStatusCode) return json;
            if (json.ValueKind == JsonValueKind.Object && json.TryGetProperty("error", out var e))
                throw new AuthException(e.GetProperty("message").GetString() ?? "Sign-in failed. Try again.", e.GetProperty("code").GetString() ?? "auth_failed");
            throw new AuthException("Sign-in failed. Try again.", "auth_failed");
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
            "INVALID_MFA_PENDING_CREDENTIAL" => "This sign-in took too long. Sign in with your password again.",
            "INVALID_CODE" => "That code is not right. Enter the current code from your authenticator app.",
            "MISSING_CODE" => "Enter the code from your authenticator app.",
            "UNVERIFIED_EMAIL" => "Verify your email address before turning on two-step sign-in.",
            "CREDENTIAL_TOO_OLD_LOGIN_AGAIN" => "Sign in again to change two-step sign-in.",
            "TOKEN_EXPIRED" or "INVALID_REFRESH_TOKEN" or "USER_NOT_FOUND" => "Sign in again.",
            _ => "Sign-in failed. Try again.",
        }, code);
    }
}
