using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace SecApper.Cloud;

/// <summary>An error answer from the Secapper API (docs/api/openapi.yaml, Error schema).</summary>
public sealed class CloudApiException(HttpStatusCode status, string code, string message, JsonElement? details = null) : Exception(message)
{
    public HttpStatusCode Status { get; } = status;
    public string Code { get; } = code;
    public JsonElement? Details { get; } = details;
}

/// <summary>Thin HTTP client for the Secapper API. The caller supplies a valid ID token.</summary>
public sealed class ApiClient(HttpClient http, CloudSettings settings)
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>A GET whose answer is text (the activity CSV export).</summary>
    public async Task<string> GetTextAsync(string path, string idToken, string? deviceId, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, settings.ApiBaseUrl + path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);
        if (deviceId is not null) req.Headers.Add("X-Device-Id", deviceId);
        HttpResponseMessage res;
        try
        {
            res = await http.SendAsync(req, ct);
        }
        catch (HttpRequestException)
        {
            throw new CloudApiException(0, "offline", $"Cannot reach the Secapper server at {settings.ApiBaseUrl}.");
        }
        using (res)
        {
            string text = await res.Content.ReadAsStringAsync(ct);
            if (res.IsSuccessStatusCode) return text;
            throw new CloudApiException(res.StatusCode, "error", $"The server answered {(int)res.StatusCode}.");
        }
    }

    public async Task<JsonElement?> SendAsync(HttpMethod method, string path, string idToken, string? deviceId, object? body = null, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(method, settings.ApiBaseUrl + path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);
        if (deviceId is not null) req.Headers.Add("X-Device-Id", deviceId);
        if (body is not null) req.Content = JsonContent.Create(body, options: Json);

        HttpResponseMessage res;
        try
        {
            res = await http.SendAsync(req, ct);
        }
        catch (HttpRequestException)
        {
            throw new CloudApiException(0, "offline", $"Cannot reach the Secapper server at {settings.ApiBaseUrl}.");
        }
        using (res)
        {
            string text = await res.Content.ReadAsStringAsync(ct);
            JsonElement? json = string.IsNullOrWhiteSpace(text) ? null : JsonDocument.Parse(text).RootElement.Clone();
            if (res.IsSuccessStatusCode) return json;

            if (json is { } j && j.TryGetProperty("error", out var e))
            {
                throw new CloudApiException(res.StatusCode,
                    e.GetProperty("code").GetString() ?? "error",
                    e.GetProperty("message").GetString() ?? "The server refused the request.",
                    e.TryGetProperty("details", out var d) ? d.Clone() : null);
            }
            throw new CloudApiException(res.StatusCode, "error", $"The server answered {(int)res.StatusCode}.");
        }
    }

    /// <summary>Sends one encrypted chunk to its storage link (Azure SAS or local signed link).</summary>
    public async Task PutChunkAsync(string url, byte[] data, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Put, url) { Content = new ByteArrayContent(data) };
        req.Headers.Add("x-ms-blob-type", "BlockBlob");
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using var res = await http.SendAsync(req, ct);
        // 409 = already stored by an earlier attempt; the server checks its size on completion.
        if (!res.IsSuccessStatusCode && res.StatusCode != HttpStatusCode.Conflict)
            throw new CloudApiException(res.StatusCode, "upload_failed", $"Uploading a piece of the file failed ({(int)res.StatusCode}).");
    }

    public async Task<byte[]> GetChunkAsync(string url, CancellationToken ct = default)
    {
        using var res = await http.GetAsync(url, ct);
        if (!res.IsSuccessStatusCode)
            throw new CloudApiException(res.StatusCode, "download_failed", $"Downloading a piece of the file failed ({(int)res.StatusCode}).");
        return await res.Content.ReadAsByteArrayAsync(ct);
    }
}
