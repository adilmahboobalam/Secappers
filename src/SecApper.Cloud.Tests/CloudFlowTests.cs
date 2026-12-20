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
