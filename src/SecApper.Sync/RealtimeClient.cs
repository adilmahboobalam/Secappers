// Keeps the realtime channel open (architecture.md, section 8). It only signals; the sync engine
// still pulls the change feed itself, so a dropped connection only delays sync until the next pull.
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using SecApper.Cloud;

namespace SecApper.Sync;

public sealed class RealtimeClient : IAsyncDisposable
{
    private readonly CloudService _cloud;
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public RealtimeClient(CloudService cloud) => _cloud = cloud;

    /// <summary>The cloud has changes up to this number.</summary>
    public event Action<long>? ChangesAvailable;

    /// <summary>A command for this PC from another device: (commandId, type).</summary>
    public event Action<string, string>? CommandReceived;

    /// <summary>A security alert on the account: (alertId, kind, severity, summary).</summary>
    public event Action<string, string, string, string>? AlertReceived;

    /// <summary>This PC was signed out from another device.</summary>
    public event Action? DeviceSignedOut;

    public event Action<bool>? ConnectionChanged;

    public bool IsConnected { get; private set; }

    public void Start()
    {
        if (_loop is not null) return;
        _cts = new CancellationTokenSource();
        _loop = Task.Run(() => RunAsync(_cts.Token));
    }

    public async Task StopAsync()
    {
        if (_cts is null || _loop is null) return;
        _cts.Cancel();
        try { await _loop; } catch (OperationCanceledException) { }
        _cts.Dispose();
        _cts = null;
        _loop = null;
        SetConnected(false);
    }

    private Uri Endpoint()
    {
        var b = new UriBuilder(_cloud.ApiBaseUrl.TrimEnd('/') + "/v1/realtime");
        b.Scheme = b.Scheme == Uri.UriSchemeHttps ? "wss" : "ws";
        return b.Uri;
    }

    private async Task RunAsync(CancellationToken ct)
    {
        var backoff = TimeSpan.FromSeconds(2);
        while (!ct.IsCancellationRequested)
        {
            bool signedOut = false;
            try
            {
                using var ws = new ClientWebSocket();
                ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(30);
                using (var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    connectTimeout.CancelAfter(TimeSpan.FromSeconds(15));
                    await ws.ConnectAsync(Endpoint(), connectTimeout.Token);
                }
                string token = await _cloud.GetIdTokenAsync(ct);
                await SendAsync(ws, new { type = "auth", token, deviceId = _cloud.DeviceId }, ct);

                while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
                {
                    string? text = await ReceiveAsync(ws, ct);
                    if (text is null) break;
                    if (!IsConnected)
                    {
                        SetConnected(true);
                        backoff = TimeSpan.FromSeconds(2);
                    }
                    signedOut |= Handle(text);
                }
                // 4003: this device was signed out (see server/src/realtime.ts).
                if ((int?)ws.CloseStatus == 4003) signedOut = true;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is WebSocketException or HttpRequestException or OperationCanceledException or IOException or AuthException or CloudApiException)
            {
                // Server unreachable or sign-in needs refreshing: try again after a pause.
            }
            SetConnected(false);
            if (signedOut)
            {
                DeviceSignedOut?.Invoke();
                return;
            }
            try { await Task.Delay(backoff, ct); } catch (OperationCanceledException) { break; }
            backoff = TimeSpan.FromSeconds(Math.Min(backoff.TotalSeconds * 2, 60));
        }
    }

    /// <summary>Handles one message. Returns true if this device was signed out.</summary>
    private bool Handle(string text)
    {
        JsonElement msg;
        try { msg = JsonDocument.Parse(text).RootElement; } catch (JsonException) { return false; }
        string? type = msg.TryGetProperty("type", out var t) ? t.GetString() : null;
        string? deviceId = msg.TryGetProperty("deviceId", out var d) ? d.GetString() : null;
        switch (type)
        {
            case "ready":
            case "changes":
                if (msg.TryGetProperty("latestSeq", out var seq) && seq.TryGetInt64(out long n)) ChangesAvailable?.Invoke(n);
                break;
            case "command" when deviceId == _cloud.DeviceId:
                CommandReceived?.Invoke(msg.GetProperty("commandId").GetString()!, msg.GetProperty("command").GetString()!);
                break;
            case "alert":
                AlertReceived?.Invoke(Text(msg, "alertId"), Text(msg, "kind"), Text(msg, "severity"), Text(msg, "summary"));
                break;
            case "device_revoked" when deviceId == _cloud.DeviceId:
                return true;
        }
        return false;
    }

    private static string Text(JsonElement msg, string name) =>
        msg.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private void SetConnected(bool connected)
    {
        if (IsConnected == connected) return;
        IsConnected = connected;
        ConnectionChanged?.Invoke(connected);
    }

    private static Task SendAsync(ClientWebSocket ws, object message, CancellationToken ct) =>
        ws.SendAsync(JsonSerializer.SerializeToUtf8Bytes(message), WebSocketMessageType.Text, true, ct);

    /// <summary>One whole text message, or null when the server closed the connection.</summary>
    private static async Task<string?> ReceiveAsync(ClientWebSocket ws, CancellationToken ct)
    {
        var buffer = new byte[4096];
        using var message = new MemoryStream();
        while (true)
        {
            var r = await ws.ReceiveAsync(buffer, ct);
            if (r.MessageType == WebSocketMessageType.Close) return null;
            message.Write(buffer, 0, r.Count);
            if (message.Length > 64 * 1024) throw new IOException("Realtime message too large.");
            if (r.EndOfMessage) return Encoding.UTF8.GetString(message.GetBuffer(), 0, (int)message.Length);
        }
    }

    public async ValueTask DisposeAsync() => await StopAsync();
}
