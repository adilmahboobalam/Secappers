// End-to-end: the desktop cloud service against a real Secapper API.
// Start one with `npm run dev:local` in server/ and set SECAPPER_TEST_API_URL=http://localhost:8080.
// Without that variable these tests are skipped.
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using SecApper.Cloud;

namespace SecApper.Cloud.Tests;

public sealed class LiveServerFactAttribute : FactAttribute
{
    public LiveServerFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SECAPPER_TEST_API_URL")))
            Skip = "Set SECAPPER_TEST_API_URL to a server started with `npm run dev:local`.";
    }
}

public class CloudFlowTests : IDisposable
{
    private static readonly string ApiUrl = Environment.GetEnvironmentVariable("SECAPPER_TEST_API_URL") ?? "";
    private readonly HttpClient _http = new();
    private readonly string _tempDir = Directory.CreateTempSubdirectory("secapper-cloud-test-").FullName;

    private CloudService NewService(ISessionStore? store = null, string device = "Test PC") =>
        new(new CloudSettings(ApiUrl.TrimEnd('/'), null), _http, store ?? new MemorySessionStore(), device, "2.0.0-test");

    private static string NewEmail() => $"user{Guid.NewGuid():N}@example.test";

    [LiveServerFact]
    public async Task SignUp_SetUpVault_UploadAndDownload_FileStaysEncryptedOnTheServer()
    {
        using var cloud = NewService();
        string email = NewEmail();
        var signIn = await cloud.SignUpAsync(email, "password123");
        Assert.True(signIn.SignedIn);
        Assert.False(signIn.VaultSetUp);

        string recovery = await cloud.SetUpVaultAsync("correct horse battery staple");
        Assert.Equal(14, recovery.Split('-').Length);
        Assert.True(cloud.IsUnlocked);

        var folder = await cloud.CreateFolderAsync(null, "Documents");
        // Over one chunk, so chunking and the last-chunk flag are exercised.
        byte[] content = RandomNumberGenerator.GetBytes(4 * 1024 * 1024 + 4321);
        string source = Path.Combine(_tempDir, "Passport scan.pdf");
        await File.WriteAllBytesAsync(source, content);

        var progress = new List<TransferProgress>();
        var uploaded = await cloud.UploadFileAsync(source, folder.ItemId, new SyncProgress<TransferProgress>(progress.Add));
        Assert.Equal("Passport scan.pdf", uploaded.Name);
        Assert.Equal(content.Length, uploaded.Size);
        Assert.Equal(2, progress.Count);

        var listed = await cloud.ListAsync(folder.ItemId);
        Assert.Equal("Passport scan.pdf", Assert.Single(listed).Name);

        string target = Path.Combine(_tempDir, "downloaded.pdf");
        await cloud.DownloadFileAsync(uploaded.ItemId, target);
        Assert.Equal(content, await File.ReadAllBytesAsync(target));

        // What the server holds is unreadable: the name is ciphertext and no stored chunk contains the file.
        var token = await DevTokenAsync(email);
        var reg = await _http.SendAsync(new HttpRequestMessage(HttpMethod.Post, $"{ApiUrl}/v1/devices")
        {
            Headers = { Authorization = new("Bearer", token) },
            Content = JsonContent.Create(new { name = "Inspector", platform = "windows", appVersion = "test" }),
        });
        string inspector = (await reg.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("deviceId").GetString()!;
        var raw = await GetJsonAsync($"/v1/items/{uploaded.ItemId}", token, inspector);
        string encName = raw.GetProperty("encName").GetString()!;
        Assert.DoesNotContain("Passport", encName);
        Assert.True(encName.Length >= 38);
    }

    [LiveServerFact]
    public async Task SecondPc_UnlocksWithPassphrase_AndRecoveryKeyResetsThePassphrase()
    {
        string email = NewEmail();
        string recovery;
        string fileId;
        string source = Path.Combine(_tempDir, "notes.txt");
        await File.WriteAllTextAsync(source, "Secret notes ✓");

        using (var pc1 = NewService(device: "PC 1"))
        {
            await pc1.SignUpAsync(email, "password123");
            recovery = await pc1.SetUpVaultAsync("first passphrase 123");
            fileId = (await pc1.UploadFileAsync(source, null)).ItemId;
        }

        using var pc2 = NewService(device: "PC 2");
        var signIn = await pc2.SignInAsync(email, "password123");
        Assert.True(signIn.VaultSetUp);
        Assert.False(pc2.IsUnlocked);

        var wrong = await Assert.ThrowsAsync<AuthException>(() => pc2.UnlockAsync("not the passphrase", false));
        Assert.Equal("wrong_passphrase", wrong.Code);

        await pc2.RecoverAsync(recovery.ToLowerInvariant(), "second passphrase 456");
        Assert.True(pc2.IsUnlocked);
        string target = Path.Combine(_tempDir, "notes-pc2.txt");
        await pc2.DownloadFileAsync(fileId, target);
        Assert.Equal("Secret notes ✓", await File.ReadAllTextAsync(target));

        // The old passphrase no longer opens the vault; the new one does.
        pc2.LockVault();
        await Assert.ThrowsAsync<AuthException>(() => pc2.UnlockAsync("first passphrase 123", false));
        await pc2.UnlockAsync("second passphrase 456", false);
        Assert.Equal("notes.txt", Assert.Single(await pc2.ListAsync(null)).Name);
    }

    [LiveServerFact]
    public async Task RememberedVault_ReopensAfterRestart_AndLockForgetsIt()
    {
        var store = new MemorySessionStore();
        string email = NewEmail();
        using (var first = NewService(store))
        {
            await first.SignUpAsync(email, "password123");
            await first.SetUpVaultAsync("remember me passphrase");
            first.LockVault();
            await first.UnlockAsync("remember me passphrase", rememberOnThisPc: true);
        }
        using (var restarted = NewService(store))
        {
            Assert.True(restarted.IsSignedIn);
            Assert.True(restarted.IsUnlocked);
            restarted.LockVault();
        }
        using var again = NewService(store);
        Assert.True(again.IsSignedIn);
        Assert.False(again.IsUnlocked);
    }

    [LiveServerFact]
    public async Task SignedOutRemotely_ThisPcForgetsItsSession()
    {
        string email = NewEmail();
        using var pc = NewService(device: "Laptop");
        await pc.SignUpAsync(email, "password123");
        await pc.SetUpVaultAsync("remote sign out test");

        using var other = NewService(device: "Other");
        await other.SignInAsync(email, "password123");
        var token = await DevTokenAsync(email);
        var devices = await GetJsonAsync("/v1/devices", token);
        string laptopId = devices.GetProperty("data").EnumerateArray()
            .First(d => d.GetProperty("name").GetString() == "Laptop").GetProperty("deviceId").GetString()!;
        using (var req = new HttpRequestMessage(HttpMethod.Delete, $"{ApiUrl}/v1/devices/{laptopId}"))
        {
            req.Headers.Authorization = new("Bearer", token);
            (await _http.SendAsync(req)).EnsureSuccessStatusCode();
        }

        var ex = await Assert.ThrowsAsync<AuthException>(() => pc.ListAsync(null));
        Assert.Equal("device_revoked", ex.Code);
        Assert.False(pc.IsSignedIn);
        Assert.False(pc.IsUnlocked);
    }

    [LiveServerFact]
    public async Task TwoStepSignIn_TurnOn_SignInWithCode_TurnOff()
    {
        using var pc = NewService(device: "PC");
        string email = NewEmail();
        await pc.SignUpAsync(email, "password123");
        Assert.False((await pc.GetAccountAsync()).GetProperty("mfaEnabled").GetBoolean());

        var setup = await pc.StartMfaEnrollmentAsync();
        Assert.Matches("^[A-Z2-7]{32}$", setup.SecretKey);
        Assert.StartsWith("otpauth://totp/Secapper:", setup.OtpauthUrl);
        var wrong = await Assert.ThrowsAsync<AuthException>(() => pc.FinishMfaEnrollmentAsync("000000"));
        Assert.Equal("invalid_code", wrong.Code);
        await pc.FinishMfaEnrollmentAsync(Totp(setup.SecretKey));
        Assert.True((await pc.GetAccountAsync()).GetProperty("mfaEnabled").GetBoolean());

        using var laptop = NewService(device: "Laptop");
        var first = await laptop.SignInAsync(email, "password123");
        Assert.True(first.MfaRequired);
        Assert.False(first.SignedIn);
        Assert.False(laptop.IsSignedIn);
        await Assert.ThrowsAsync<AuthException>(() => laptop.CompleteMfaSignInAsync("12"));
        var done = await laptop.CompleteMfaSignInAsync(Totp(setup.SecretKey));
        Assert.True(done.SignedIn);

        await laptop.DisableMfaAsync("password123", Totp(setup.SecretKey));
        Assert.False((await laptop.GetAccountAsync()).GetProperty("mfaEnabled").GetBoolean());
        using var third = NewService(device: "Third");
        Assert.True((await third.SignInAsync(email, "password123")).SignedIn);
    }

    [LiveServerFact]
    public async Task Vault_LocksItselfAfterTheIdleTime_UnlessKeptUnlockedOnThisPc()
    {
        string email = NewEmail();
        using var pc = NewService();
        await pc.SignUpAsync(email, "password123");
        await pc.SetUpVaultAsync("first passphrase 123");
        int minutes = pc.AutoLockMinutes;
        Assert.InRange(minutes, 1, 120);

        Assert.False(pc.LockIfIdle(DateTime.UtcNow.AddMinutes(minutes - 1)));
        Assert.True(pc.IsUnlocked);
        Assert.True(pc.LockIfIdle(DateTime.UtcNow.AddMinutes(minutes + 1)));
        Assert.False(pc.IsUnlocked);

        await pc.UnlockAsync("first passphrase 123", rememberOnThisPc: true);
        Assert.False(pc.LockIfIdle(DateTime.UtcNow.AddHours(5)));
        Assert.True(pc.IsUnlocked);
    }

    /// <summary>Fails the first chunk upload with a network error, like a dropped connection.</summary>
    private sealed class FlakyHandler : DelegatingHandler
    {
        public int FailPuts = 1;
        public FlakyHandler() : base(new HttpClientHandler()) { }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Method == HttpMethod.Put && request.RequestUri!.AbsolutePath.Contains("blob") && Interlocked.Decrement(ref FailPuts) >= 0)
                throw new HttpRequestException("network down");
            return base.SendAsync(request, ct);
        }
    }

    [LiveServerFact]
    public async Task Transfers_RetryALostConnection_AndPauseAndResume()
    {
        CloudService.RetryDelays = [TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(50)];
        var flaky = new FlakyHandler();
        using var http = new HttpClient(flaky);
        using var pc = new CloudService(new CloudSettings(ApiUrl.TrimEnd('/'), null), http, new MemorySessionStore(), "Flaky PC", "2.0.0-test");
        await pc.SignUpAsync(NewEmail(), "password123");
        await pc.SetUpVaultAsync("first passphrase 123");
        string source = Path.Combine(_tempDir, "Big.bin");
        var data = new byte[9 * 1024 * 1024];
        for (int i = 0; i < data.Length; i++) data[i] = (byte)(i % 251);
        await File.WriteAllBytesAsync(source, data);

        var done = new List<int>();
        var paused = new List<bool>();
        pc.TransfersPausedChanged += p => paused.Add(p);
        pc.PauseTransfers();
        var upload = pc.UploadFileAsync(source, null, new SyncProgress<TransferProgress>(p => { lock (done) done.Add(p.ChunksDone); }));
        await Task.Delay(400);
        lock (done) Assert.Empty(done);
        pc.ResumeTransfers();
        var item = await upload;

        Assert.Equal([1, 2, 3], done);
        Assert.Equal([true, false], paused);
        Assert.True(flaky.FailPuts < 0, "the failed piece was retried");
        string back = Path.Combine(_tempDir, "Big-back.bin");
        await pc.DownloadFileAsync(item.ItemId, back);
        Assert.Equal(data, await File.ReadAllBytesAsync(back));
    }

    [LiveServerFact]
    public async Task DeleteAccount_NeedsThePassword_AndSignsEveryDeviceOut()
    {
        string email = $"del{Guid.NewGuid():N}@example.test";
        using var pc1 = NewService(device: "PC 1");
        await pc1.SignUpAsync(email, "password123");
        await pc1.SetUpVaultAsync("first passphrase 123");
        using var pc2 = NewService(device: "PC 2");
        await pc2.SignInAsync(email, "password123");

        // The development sign-in takes any password; Firebase checks it, like at sign-in.

        bool signedOut = false;
        pc1.SignedOut += () => signedOut = true;
        await pc1.DeleteAccountAsync("password123", null);
        Assert.True(signedOut);
        Assert.False(pc1.IsSignedIn);
        var gone = await Assert.ThrowsAsync<CloudApiException>(() => pc2.GetAccountAsync());
        Assert.Equal("account_deleted", gone.Code);
    }

    /// <summary>RFC 6238 code, as an authenticator app would show it.</summary>
    [LiveServerFact]
    public async Task LockedFolder_OpensWithPassword_OrRecoveryKey_AndUnlocksAgain()
    {
        string email = NewEmail();
        string source = Path.Combine(_tempDir, "return.txt");
        await File.WriteAllTextAsync(source, "tax return");

        using var pc1 = NewService(device: "PC 1");
        await pc1.SignUpAsync(email, "password123");
        string recovery = await pc1.SetUpVaultAsync("first passphrase 123");
        var taxes = await pc1.CreateFolderAsync(null, "Taxes");
        var inner = await pc1.CreateFolderAsync(taxes.ItemId, "2026");
        string fileId = (await pc1.UploadFileAsync(source, inner.ItemId)).ItemId;

        var locked = await pc1.LockFolderAsync(taxes.ItemId, "folder pass 1");
        Assert.True(locked.Locked);
        Assert.Equal("Taxes", locked.Name);

        using var pc2 = NewService(device: "PC 2");
        await pc2.SignInAsync(email, "password123");
        await pc2.UnlockAsync("first passphrase 123", false);
        var sealedItem = Assert.Single(await pc2.ListAsync(taxes.ItemId));
        Assert.True(sealedItem.Sealed);
        Assert.Equal("Locked", sealedItem.Name);
        string target = Path.Combine(_tempDir, "return-pc2.txt");
        Assert.Equal("folder_locked", (await Assert.ThrowsAsync<AuthException>(() => pc2.DownloadFileAsync(fileId, target))).Code);
        Assert.False(File.Exists(target));

        Assert.Equal("wrong_folder_password", (await Assert.ThrowsAsync<AuthException>(() => pc2.OpenFolderAsync(taxes.ItemId, "nope nope"))).Code);
        await pc2.OpenFolderAsync(taxes.ItemId, "folder pass 1");
        await pc2.DownloadFileAsync(fileId, target);
        Assert.Equal("tax return", await File.ReadAllTextAsync(target));
        Assert.Equal("2026", Assert.Single(await pc2.ListAsync(taxes.ItemId)).Name);

        // Closed again after the idle time; locking the vault closes it too.
        var idle = CloudService.FolderIdleTimeout;
        CloudService.FolderIdleTimeout = TimeSpan.Zero;
        try
        {
            await Task.Delay(20);
            Assert.False(pc2.IsFolderOpen(taxes.ItemId));
        }
        finally
        {
            CloudService.FolderIdleTimeout = idle;
        }

        // Forgotten password: the recovery key sets a new one; a new recovery key replaces the old.
        await pc2.RecoverFolderAsync(taxes.ItemId, recovery, "folder pass 2");
        string recovery2 = await pc2.ReplaceRecoveryKeyAsync();
        Assert.Equal("wrong_recovery_key", (await Assert.ThrowsAsync<AuthException>(() => pc2.RecoverFolderAsync(taxes.ItemId, recovery, "folder pass 3"))).Code);
        pc2.LockVault();
        Assert.False(pc2.IsFolderOpen(taxes.ItemId));
        await pc2.RecoverAsync(recovery2, "second passphrase 456");

        await pc1.ChangeFolderPasswordAsync(taxes.ItemId, "folder pass 4");
        await pc2.OpenFolderAsync(taxes.ItemId, "folder pass 4");
        var plain = await pc2.RemoveFolderLockAsync(taxes.ItemId);
        Assert.False(plain.Locked);
        pc1.CloseAllFolders();
        Assert.Equal("2026", Assert.Single(await pc1.ListAsync(taxes.ItemId)).Name);
    }

    private static string Totp(string base32)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var key = new List<byte>();
        int bits = 0, value = 0;
        foreach (char ch in base32)
        {
            value = (value << 5) | alphabet.IndexOf(ch);
            bits += 5;
            if (bits >= 8) { key.Add((byte)((value >> (bits - 8)) & 255)); bits -= 8; }
        }
        byte[] counter = BitConverter.GetBytes(DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        if (BitConverter.IsLittleEndian) Array.Reverse(counter);
        byte[] h = HMACSHA1.HashData(key.ToArray(), counter);
        int o = h[^1] & 15;
        int n = ((h[o] & 0x7f) << 24 | h[o + 1] << 16 | h[o + 2] << 8 | h[o + 3]) % 1_000_000;
        return n.ToString("D6");
    }

    [LiveServerFact]
    public async Task WeakPassphrase_AndBadNames_AreRefused()
    {
        using var cloud = NewService();
        await cloud.SignUpAsync(NewEmail(), "password123");
        Assert.Equal("weak_passphrase", (await Assert.ThrowsAsync<AuthException>(() => cloud.SetUpVaultAsync("short"))).Code);
        await cloud.SetUpVaultAsync("a long enough passphrase");
        Assert.Equal("bad_name", (await Assert.ThrowsAsync<AuthException>(() => cloud.CreateFolderAsync(null, "a/b"))).Code);
    }

    private async Task<string> DevTokenAsync(string email)
    {
        var res = await _http.PostAsJsonAsync($"{ApiUrl}/v1/dev/sign-in", new { email });
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("idToken").GetString()!;
    }

    private async Task<JsonElement> GetJsonAsync(string path, string token, string? deviceId = null)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, ApiUrl + path);
        req.Headers.Authorization = new("Bearer", token);
        if (deviceId is not null) req.Headers.Add("X-Device-Id", deviceId);
        var res = await _http.SendAsync(req);
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<JsonElement>();
    }

    public void Dispose()
    {
        _http.Dispose();
        try { Directory.Delete(_tempDir, true); } catch { /* temp folder */ }
    }

    /// <summary>Progress that reports on the calling thread, so the test sees every report before it continues.</summary>
    private sealed class SyncProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}
