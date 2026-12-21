using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace SecApper.Cloud;

/// <summary>Activity log, alerts and insights (Phase 6, FR-ACT and FR-AI). Answers are passed to the screens as JSON.</summary>
public sealed partial class CloudService
{
    /// <summary>
    /// Coarse passphrase strength, measured on this PC; only the word is sent for the security
    /// score. Same rules as passphraseStrength() in packages/cloud.
    /// </summary>
    public static string PassphraseStrength(string p)
    {
        int words = p.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Count(w => w.Length >= 3);
        int classes = new[] { "[a-z]", "[A-Z]", "[0-9]", @"[^a-zA-Z0-9\s]" }.Count(r => Regex.IsMatch(p, r));
        bool repeated = Regex.IsMatch(p, @"(.)\1{3,}") || Regex.IsMatch(p, "^(?:password|qwerty|123456|secapper)", RegexOptions.IgnoreCase);
        if (repeated || p.Length < 12) return "weak";
        if (p.Length >= 20 || (words >= 4 && p.Length >= 16) || (p.Length >= 14 && classes >= 3)) return "strong";
        return "fair";
    }

    public async Task<JsonElement> GetAccountAsync(CancellationToken ct = default) =>
        (await CallAsync(HttpMethod.Get, "/v1/account", needsDevice: false, ct: ct))!.Value;

    /// <summary>Turns AI features on or off (FR-AI-08): anomalyDetection, recommendations, storageReport, organiser.</summary>
    public async Task<JsonElement> SetAiFeaturesAsync(IReadOnlyDictionary<string, bool> features, CancellationToken ct = default) =>
        (await CallAsync(HttpMethod.Patch, "/v1/account", new { aiFeatures = features }, needsDevice: false, ct: ct))!.Value;

    /// <summary>What this PC knows about the account's protection. Never fails the calling action.</summary>
    public async Task ReportPostureAsync(bool? recoveryKeyConfirmed = null, string? passphraseStrength = null, CancellationToken ct = default)
    {
        var posture = new Dictionary<string, object>();
        if (recoveryKeyConfirmed is { } r) posture["recoveryKeyConfirmed"] = r;
        if (passphraseStrength is { } s) posture["passphraseStrength"] = s;
        try
        {
            await CallAsync(HttpMethod.Patch, "/v1/account", new { posture }, needsDevice: false, ct: ct);
        }
        catch (Exception ex) when (ex is CloudApiException or AuthException)
        {
        }
    }

    /// <summary>Reports an event only this PC sees (vault opens, failed unlocks, local locks). Fire and forget.</summary>
    public void ReportActivity(string type, string? itemId = null, int? count = null)
    {
        if (_session?.DeviceId is null) return;
        var e = new Dictionary<string, object> { ["type"] = type, ["at"] = DateTimeOffset.UtcNow.ToString("o") };
        if (itemId is not null) e["itemId"] = itemId;
        if (count is > 1) e["count"] = count.Value;
        _ = Task.Run(async () =>
        {
            try
            {
                await CallAsync(HttpMethod.Post, "/v1/activity", new { events = new[] { e } }, forgetIfRevoked: false);
            }
            catch
            {
                // Offline: the event is not important enough to queue.
            }
        });
    }

    public async Task<JsonElement> ListActivityAsync(string? type = null, string? cursor = null, int limit = 100, CancellationToken ct = default)
    {
        var q = new List<string> { $"limit={limit}" };
        if (!string.IsNullOrEmpty(type)) q.Add("type=" + Uri.EscapeDataString(type));
        if (!string.IsNullOrEmpty(cursor)) q.Add("cursor=" + Uri.EscapeDataString(cursor));
        return (await CallAsync(HttpMethod.Get, "/v1/activity?" + string.Join("&", q), ct: ct))!.Value;
    }

    /// <summary>The activity log as CSV (FR-ACT-02).</summary>
    public async Task<string> ExportActivityCsvAsync(CancellationToken ct = default) =>
        await _api.GetTextAsync("/v1/activity/export", await IdTokenAsync(ct), _session!.DeviceId, ct);

    public async Task<JsonElement> ListAlertsAsync(string? status = null, CancellationToken ct = default) =>
        (await CallAsync(HttpMethod.Get, "/v1/alerts" + (status is null ? "" : "?status=" + status), ct: ct))!.Value;

    /// <summary>"confirmed" = this wasn't me (signs that device out); "dismissed" = this was me.</summary>
    public async Task<JsonElement> ResolveAlertAsync(string alertId, string status, CancellationToken ct = default) =>
        (await CallAsync(HttpMethod.Patch, $"/v1/alerts/{Uri.EscapeDataString(alertId)}", new { status }, ct: ct))!.Value;

    /// <summary>Tells the user's other devices that ransomware was stopped on this PC (FR-RAN-02).</summary>
    public async Task<JsonElement> RaiseRansomwareAlertAsync(string severity, double? score, DateTimeOffset startedAt,
        IEnumerable<string> reasons, IEnumerable<string> actionsTaken, CancellationToken ct = default)
    {
        var body = new Dictionary<string, object>
        {
            ["kind"] = "ransomware",
            ["severity"] = severity,
            ["startedAt"] = startedAt.ToUniversalTime().ToString("o"),
            ["reasons"] = reasons.Select(r => r.Length > 200 ? r[..200] : r).Take(20).DefaultIfEmpty("Suspicious file activity").ToArray(),
            ["actionsTaken"] = actionsTaken.ToArray(),
        };
        if (score is { } s) body["score"] = Math.Clamp(s, 0, 1);
        return (await CallAsync(HttpMethod.Post, "/v1/alerts", body, ct: ct))!.Value;
    }

    public async Task<JsonElement> GetSecurityInsightsAsync(CancellationToken ct = default) =>
        (await CallAsync(HttpMethod.Get, "/v1/insights/security", ct: ct))!.Value;

    public Task DismissRecommendationAsync(string id, CancellationToken ct = default) =>
        CallAsync(HttpMethod.Post, $"/v1/insights/recommendations/{Uri.EscapeDataString(id)}/dismiss", ct: ct);

    public async Task<JsonElement> GetStorageInsightsAsync(CancellationToken ct = default) =>
        (await CallAsync(HttpMethod.Get, "/v1/insights/storage", ct: ct))!.Value;

    /// <summary>Facts about this PC for the security score.</summary>
    public Task ReportDeviceAsync(bool? ransomwareProtection = null, int? sensitiveUnlocked = null, CancellationToken ct = default)
    {
        var body = new Dictionary<string, object>();
        if (ransomwareProtection is { } r) body["ransomwareProtection"] = r;
        if (sensitiveUnlocked is { } n) body["sensitiveUnlocked"] = n;
        return CallAsync(HttpMethod.Patch, "/v1/devices/me", body, ct: ct);
    }
}
