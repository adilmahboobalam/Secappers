// Restore after a ransomware attack (FR-RAN-04, UC-09 steps 6-7). Sync is paused when an attack
// is seen, so the cloud still holds the files as they were. This lists the synced files that
// changed, disappeared or appeared on this PC since the attack began, and puts back the last cloud
// version from before it. Nothing is deleted: files that appeared go to the Recycle Bin.
using SecApper.Cloud;

namespace SecApper.Sync;

/// <summary>One file to put back (<see cref="VersionId"/> set) or to remove (it appeared during the attack).</summary>
public sealed record RestoreItem(
    string RootId, string RootKind, string RelativePath, string LocalPath, string? ItemId, string? VersionId,
    DateTimeOffset? VersionCreatedAt, string Action);

/// <param name="Unavailable">Synced folders that could not be checked (locked or missing): unlock them and look again.</param>
public sealed record RestorePlan(DateTimeOffset Since, IReadOnlyList<RestoreItem> Items, IReadOnlyList<string> Unavailable);

public sealed record RestoreResult(int Restored, int Removed, IReadOnlyList<SyncProblem> Problems);

public sealed partial class SyncEngine
{
    /// <summary>Synced files changed on this PC since <paramref name="since"/>, and the cloud version from before it.</summary>
    public async Task<RestorePlan> PlanRestoreAsync(DateTimeOffset since, CancellationToken ct = default)
    {
        var s = _state ?? throw new InvalidOperationException("Start sync first.");
        await _cycleLock.WaitAsync(ct);
        try
        {
            await PullAsync(s, ct); // the cloud as it is now; pulling changes nothing on disk
            var items = new List<RestoreItem>();
            var unavailable = new List<string>();
            long sinceTicks = since.UtcDateTime.Ticks;
            foreach (var root in s.Roots)
            {
                var unreadable = new List<string>();
                Dictionary<string, LocalItem> local;
                try
                {
                    if (!Directory.Exists(root.LocalPath)) throw new DirectoryNotFoundException();
                    local = Scan(root, unreadable);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    unavailable.Add(root.LocalPath);
                    continue;
                }
                if (unreadable.Count > 0) unavailable.Add(root.LocalPath);
                string kind = root.Kind == SyncRootKind.Vault ? "vault" : "backup";
                var baseMap = s.BaseOf(root);

                foreach (var (rel, b) in baseMap.Where(kv => !kv.Value.IsFolder).ToList())
                {
                    if (unreadable.Any(u => PathRules.Comparer.Equals(rel, u) || PathRules.IsInside(rel, u))) continue;
                    // Only files touched since the attack began (or changed in the cloud) are looked at closely.
                    bool missing = !local.TryGetValue(rel, out var l);
                    bool touched = missing || l!.MtimeTicks >= sinceTicks;
                    bool cloudChanged = s.Cloud.TryGetValue(b.ItemId, out var ce) && ce.VersionId != b.VersionId;
                    if (!touched && !cloudChanged) continue;
                    if (ce is null || ce.InTrash) continue; // gone from the cloud: nothing to restore from
                    bool localChanged = missing || !await IsUnchangedAsync(PathRules.ToLocal(root.LocalPath, rel), b, ct);

                    var versions = await _cloud.ListVersionsAsync(b.ItemId, ct);
                    var before = versions.Where(x => x.CreatedAt < since).OrderByDescending(x => x.CreatedAt).FirstOrDefault();
                    string localPath = PathRules.ToLocal(root.LocalPath, rel);
                    if (before is null)
                    {
                        // Created during the attack (an encrypted copy or a ransom note uploaded before the pause).
                        items.Add(new RestoreItem(root.RootId, kind, rel, localPath, b.ItemId, null, null, "remove"));
                        continue;
                    }
                    bool needed = localChanged || versions.First(x => x.IsCurrent).VersionId != before.VersionId;
                    if (needed) items.Add(new RestoreItem(root.RootId, kind, rel, localPath, b.ItemId, before.VersionId, before.CreatedAt, "restore"));
                }

                // Files that appeared on this PC during the attack and were never synced (renamed copies, ransom notes).
                // A rename keeps the old time, so a synced file's name plus an added extension counts too.
                var missingNames = baseMap.Where(kv => !kv.Value.IsFolder && !local.ContainsKey(kv.Key)).Select(kv => kv.Key + ".").ToList();
                foreach (var (rel, l) in local.Where(kv => !kv.Value.IsFolder && !baseMap.ContainsKey(kv.Key) &&
                             (kv.Value.MtimeTicks >= sinceTicks || missingNames.Any(m => kv.Key.StartsWith(m, StringComparison.OrdinalIgnoreCase)))))
                {
                    items.Add(new RestoreItem(root.RootId, kind, rel, PathRules.ToLocal(root.LocalPath, rel), null, null, null, "remove"));
                }
            }
            return new RestorePlan(since, items.OrderBy(i => i.Action).ThenBy(i => i.LocalPath, StringComparer.OrdinalIgnoreCase).ToList(), unavailable);
        }
        finally
        {
            _cycleLock.Release();
        }
    }

    /// <summary>
    /// Puts the files of <paramref name="plan"/> back as they were (cloud and PC), moves the files that
    /// appeared to the Recycle Bin, and resumes sync. Run it once the PC is clean.
    /// </summary>
    public async Task<RestoreResult> RestoreAsync(RestorePlan plan, CancellationToken ct = default)
    {
        var s = _state ?? throw new InvalidOperationException("Start sync first.");
        int restored = 0, removed = 0;
        var problems = new List<SyncProblem>();
        await _cycleLock.WaitAsync(ct);
        try
        {
            foreach (var item in plan.Items)
            {
                var root = s.Roots.FirstOrDefault(r => r.RootId == item.RootId);
                if (root is null) continue;
                var baseMap = s.BaseOf(root);
                try
                {
                    if (item.Action == "restore")
                    {
                        // A new cloud version from the old one (nothing is uploaded), then the same on disk.
                        var current = (await _cloud.GetItemAsync(item.ItemId!, ct)).CurrentVersionId;
                        string target = item.VersionId!;
                        if (current != target) target = await _cloud.RestoreVersionAsync(item.ItemId!, item.VersionId!, ct);
                        await DownloadAsync(root, baseMap, item.RelativePath, item.ItemId!, target, ct); // replaces the damaged copy
                        if (s.Cloud.TryGetValue(item.ItemId!, out var ce)) ce.VersionId = target;
                        restored++;
                    }
                    else
                    {
                        if (File.Exists(item.LocalPath))
                        {
                            Touch(item.LocalPath);
                            _trash.Remove(item.LocalPath, isFolder: false);
                        }
                        if (item.ItemId is not null)
                        {
                            await _cloud.TrashAsync(item.ItemId, ct);
                            s.Cloud.Remove(item.ItemId);
                        }
                        baseMap.Remove(item.RelativePath);
                        removed++;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CloudApiException or AuthException)
                {
                    problems.Add(new SyncProblem(item.LocalPath, ex.Message, DateTimeOffset.UtcNow));
                }
            }
            s.Save();
        }
        finally
        {
            _cycleLock.Release();
        }
        if (problems.Count == 0 && s.Paused) Resume();
        else Publish();
        return new RestoreResult(restored, removed, problems);
    }
}
