// Two PCs on one account, each with its own Vault folder, against a real local API
// (`npm run dev:local`). Skipped unless SECAPPER_TEST_API_URL is set.
using System.Security.Cryptography;
using SecApper.Cloud;

namespace SecApper.Sync.Tests;

public sealed class LiveServerFactAttribute : FactAttribute
{
    public LiveServerFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SECAPPER_TEST_API_URL")))
            Skip = "Set SECAPPER_TEST_API_URL to a server started with `npm run dev:local`.";
    }
}

/// <summary>Collects what sync removes, instead of the Recycle Bin.</summary>
internal sealed class TestTrash(string folder) : ILocalTrash
{
    public List<string> Removed { get; } = [];

    public void Remove(string path, bool isFolder)
    {
        Removed.Add(Path.GetFileName(path));
        string target = Path.Combine(folder, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        if (isFolder) Directory.Move(path, target);
        else File.Move(path, target);
    }
}

internal sealed class Pc(CloudService cloud, string home, TestTrash trash) : IAsyncDisposable
{
    public CloudService Cloud { get; } = cloud;
    public TestTrash Trash { get; } = trash;
    public string Vault => Path.Combine(home, "Secapper Vault");
    public string StateRoot => Path.Combine(home, "state");
    public SyncEngine Engine { get; private set; } = null!;

    public async Task StartAsync(bool auto = false, int massDeleteMinimum = 20)
    {
        Engine = new SyncEngine(Cloud, new SyncOptions
        {
            StateRoot = StateRoot,
            VaultFolder = Vault,
            AutoSync = auto,
            UseRealtime = auto,
            SettleTime = auto ? TimeSpan.FromMilliseconds(300) : TimeSpan.Zero,
            LocalTrash = Trash,
            MassDeleteMinimum = massDeleteMinimum,
        });
        await Engine.StartAsync();
    }

    public Task SyncAsync() => Engine.SyncNowAsync();

    public string PathOf(string rel) => Path.Combine(Vault, rel.Replace('/', '\\'));

    public void Write(string rel, string text)
    {
        string p = PathOf(rel);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, text);
        // A later edit in the same tick must still look changed.
        File.SetLastWriteTimeUtc(p, DateTime.UtcNow.AddSeconds(-5 - Random.Shared.Next(1000)));
    }

    public string Read(string rel) => File.ReadAllText(PathOf(rel));

    public bool Has(string rel) => File.Exists(PathOf(rel));

    public string[] Files() => Directory.Exists(Vault)
        ? Directory.GetFiles(Vault, "*", SearchOption.AllDirectories).Select(f => Path.GetRelativePath(Vault, f).Replace('\\', '/')).Order().ToArray()
        : [];

    public async ValueTask DisposeAsync()
    {
        if (Engine is not null) await Engine.DisposeAsync();
        Cloud.Dispose();
    }
}

public sealed class SyncTests : IAsyncLifetime
{
    private static readonly string ApiUrl = (Environment.GetEnvironmentVariable("SECAPPER_TEST_API_URL") ?? "").TrimEnd('/');
    private const string Passphrase = "correct horse battery staple";
    private readonly HttpClient _http = new();
    private readonly string _temp = Directory.CreateTempSubdirectory("secapper-sync-test-").FullName;
    private readonly List<Pc> _pcs = [];
    private readonly string _email = $"sync{Guid.NewGuid():N}@example.test";

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        foreach (var pc in _pcs) await pc.DisposeAsync();
        _http.Dispose();
        try { Directory.Delete(_temp, true); } catch (IOException) { }
    }

    private async Task<Pc> NewPcAsync(string name, bool first)
    {
        var cloud = new CloudService(new CloudSettings(ApiUrl, null), _http, new MemorySessionStore(), name, "2.0.0-test");
        if (first)
        {
            await cloud.SignUpAsync(_email, "password123");
            await cloud.SetUpVaultAsync(Passphrase);
        }
        else
        {
            await cloud.SignInAsync(_email, "password123");
            await cloud.UnlockAsync(Passphrase, rememberOnThisPc: false);
        }
        string home = Path.Combine(_temp, name);
        var pc = new Pc(cloud, home, new TestTrash(Path.Combine(home, "recycled")));
        _pcs.Add(pc);
        return pc;
    }

    private async Task<(Pc A, Pc B)> TwoPcsAsync(bool auto = false)
    {
        var a = await NewPcAsync("PC-A", first: true);
        var b = await NewPcAsync("PC-B", first: false);
        await a.StartAsync(auto);
        await b.StartAsync(auto);
        return (a, b);
    }

    private static void NoProblems(Pc pc) => Assert.Empty(pc.Engine.Status.Problems);

    [LiveServerFact]
    public async Task NewEditedRenamedMovedAndDeletedFiles_ReachTheOtherPc()
    {
        var (a, b) = await TwoPcsAsync();

        a.Write("Notes.txt", "first");
        a.Write("Study/Week 1/Lecture.md", "lecture notes");
        await a.SyncAsync();
        await b.SyncAsync();
        Assert.Equal(["Notes.txt", "Study/Week 1/Lecture.md"], b.Files());
        Assert.Equal("lecture notes", b.Read("Study/Week 1/Lecture.md"));

        // Edit on B comes back to A as a new version.
        b.Write("Notes.txt", "second");
        await b.SyncAsync();
        await a.SyncAsync();
        Assert.Equal("second", a.Read("Notes.txt"));

        // Rename and move on A: the cloud item is moved, not uploaded again.
        var before = (await a.Cloud.GetSnapshotAsync()).Items.Single(i => i.Name == "Lecture.md");
        Directory.CreateDirectory(a.PathOf("Archive"));
        File.Move(a.PathOf("Study/Week 1/Lecture.md"), a.PathOf("Archive/Lecture 1.md"));
        await a.SyncAsync();
        var after = (await a.Cloud.GetSnapshotAsync()).Items.Single(i => i.Name == "Lecture 1.md");
        Assert.Equal(before.ItemId, after.ItemId);
        Assert.Equal(before.CurrentVersionId, after.CurrentVersionId);
        await b.SyncAsync();
        Assert.Equal(["Archive/Lecture 1.md", "Notes.txt"], b.Files());
        Assert.True(Directory.Exists(b.PathOf("Study/Week 1"))); // the emptied folder stays until deleted

        // Delete on A: B moves its copy to the Recycle Bin; the cloud keeps it in the trash.
        File.Delete(a.PathOf("Notes.txt"));
        Directory.Delete(a.PathOf("Study"), recursive: true);
        await a.SyncAsync();
        await b.SyncAsync();
        Assert.Equal(["Archive/Lecture 1.md"], b.Files());
        Assert.False(Directory.Exists(b.PathOf("Study")));
        Assert.Contains("Notes.txt", b.Trash.Removed);
        var trash = await a.Cloud.ListAsync(null, trashed: true);
        Assert.Contains(trash, i => i.Name == "Notes.txt");
        Assert.Contains(trash, i => i.Name == "Study");
        NoProblems(a);
        NoProblems(b);
    }

    [LiveServerFact]
    public async Task SameFileChangedOnBothPcs_KeepsBothCopies()
    {
        var (a, b) = await TwoPcsAsync();
        a.Write("Report.docx", "v1");
        await a.SyncAsync();
        await b.SyncAsync();

        a.Write("Report.docx", "A's change");
        b.Write("Report.docx", "B's change");
        await a.SyncAsync(); // A uploads first and wins the name
        await b.SyncAsync(); // B's upload conflicts: its copy is set aside
        await b.SyncAsync(); // the conflicted copy is uploaded, A's version comes down
        await a.SyncAsync();

        foreach (var pc in new[] { a, b })
        {
            var files = pc.Files();
            Assert.Equal(2, files.Length);
            Assert.Equal("A's change", pc.Read("Report.docx"));
            string copy = Assert.Single(files, f => f.StartsWith("Report (conflicted copy \u2014 PC-B, ", StringComparison.Ordinal));
            Assert.Equal("B's change", pc.Read(copy));
        }
        NoProblems(a);
        NoProblems(b);
    }

    [LiveServerFact]
    public async Task EditedOnOnePc_DeletedOnTheOther_TheEditIsKept()
    {
        var (a, b) = await TwoPcsAsync();
        a.Write("Plan.txt", "v1");
        await a.SyncAsync();
        await b.SyncAsync();

        File.Delete(b.PathOf("Plan.txt"));
        a.Write("Plan.txt", "v2");
        await a.SyncAsync();
        await b.SyncAsync(); // the newer cloud version wins over the deletion
        Assert.Equal("v2", b.Read("Plan.txt"));

        b.Write("Draft.txt", "draft");
        await b.SyncAsync();
        await a.SyncAsync();
        a.Write("Draft.txt", "edited on A");
        File.Delete(b.PathOf("Draft.txt"));
        await b.SyncAsync(); // B trashes it in the cloud
        await a.SyncAsync(); // A's edit is not thrown away: uploaded again as a new file
        await b.SyncAsync();
        Assert.Equal("edited on A", b.Read("Draft.txt"));
        Assert.Empty(a.Trash.Removed);
    }

    [LiveServerFact]
    public async Task LockedFolder_IsNotKeptOnThePcs_AndComesBackWhenUnlocked()
    {
        var (a, b) = await TwoPcsAsync();
        a.Write("Taxes/Return.txt", "return");
        a.Write("Taxes/2026/Receipt.txt", "receipt");
        a.Write("Open.txt", "open");
        await a.SyncAsync();
        await b.SyncAsync();
        Assert.Equal(["Open.txt", "Taxes/2026/Receipt.txt", "Taxes/Return.txt"], b.Files());

        // B edits a file just before A locks the folder: the edit stays on B, not uploaded.
        b.Write("Taxes/Return.txt", "edited on B");
        string taxes = (await a.Cloud.ListAsync(null)).Single(i => i.Name == "Taxes").ItemId;
        await a.Cloud.LockFolderAsync(taxes, "folder pass 1");
        await a.SyncAsync();
        await b.SyncAsync();
        Assert.Equal(["Open.txt"], a.Files());
        Assert.True(Directory.Exists(a.PathOf("Taxes")), "the locked folder stays as an empty folder");
        Assert.Equal(["Open.txt", "Taxes/Return.txt"], b.Files());
        Assert.Equal("edited on B", b.Read("Taxes/Return.txt"));
        NoProblems(a);
        NoProblems(b);

        // Nothing new appears inside while it is locked, from either side.
        a.Write("Taxes/New.txt", "new");
        await a.SyncAsync();
        await b.SyncAsync();
        Assert.False(b.Has("Taxes/New.txt"));

        await a.Cloud.OpenFolderAsync(taxes, "folder pass 1");
        await a.Cloud.RemoveFolderLockAsync(taxes);
        await a.SyncAsync();
        await b.SyncAsync();
        Assert.Equal("receipt", b.Read("Taxes/2026/Receipt.txt"));
        Assert.Equal("receipt", a.Read("Taxes/2026/Receipt.txt"));
    }

    [LiveServerFact]
    public async Task AfterAnAttack_RestorePutsBackTheFilesFromBeforeIt()
    {
        var (a, b) = await TwoPcsAsync();
        a.Write("Report.docx", "good report");
        a.Write("Photos/Holiday.jpg", "good photo");
        a.Write("Notes.txt", "good notes");
        a.Write("Untouched.txt", "untouched");
        await a.SyncAsync();
        await b.SyncAsync();
        await Task.Delay(1500);
        var since = DateTimeOffset.UtcNow;
        await Task.Delay(1500);

        // The attack: one damaged file reaches the cloud before the alert pauses sync.
        File.WriteAllBytes(a.PathOf("Report.docx"), System.Security.Cryptography.RandomNumberGenerator.GetBytes(500));
        await a.SyncAsync();
        a.Engine.Pause("Ransomware protection saw suspicious activity.");
        File.WriteAllBytes(a.PathOf("Photos/Holiday.jpg"), System.Security.Cryptography.RandomNumberGenerator.GetBytes(500));
        File.Move(a.PathOf("Notes.txt"), a.PathOf("Notes.txt.x7f2a"));
        a.Write("HOW_TO_DECRYPT.txt", "pay us");
        File.SetLastWriteTimeUtc(a.PathOf("HOW_TO_DECRYPT.txt"), DateTime.UtcNow);
        await b.SyncAsync();
        Assert.NotEqual("good report", b.Read("Report.docx")); // the damage that got through

        var plan = await a.Engine.PlanRestoreAsync(since);
        Assert.Equal(["Notes.txt", "Photos/Holiday.jpg", "Report.docx"],
            plan.Items.Where(i => i.Action == "restore").Select(i => i.RelativePath).Order().ToArray());
        Assert.Equal(["HOW_TO_DECRYPT.txt", "Notes.txt.x7f2a"],
            plan.Items.Where(i => i.Action == "remove").Select(i => i.RelativePath).Order().ToArray());
        Assert.Empty(plan.Unavailable);

        var result = await a.Engine.RestoreAsync(plan);
        Assert.Empty(result.Problems);
        Assert.Equal(3, result.Restored);
        Assert.Equal(2, result.Removed);
        Assert.False(a.Engine.Status.Paused, "sync resumes after the restore");
        await a.SyncAsync();
        await b.SyncAsync();
        string[] expected = ["Notes.txt", "Photos/Holiday.jpg", "Report.docx", "Untouched.txt"];
        Assert.Equal(expected, a.Files());
        Assert.Equal(expected, b.Files());
        Assert.Equal("good report", a.Read("Report.docx"));
        Assert.Equal("good report", b.Read("Report.docx"));
        Assert.Equal("good photo", a.Read("Photos/Holiday.jpg"));
        Assert.Equal("good notes", a.Read("Notes.txt"));
        Assert.Contains("HOW_TO_DECRYPT.txt", a.Trash.Removed);
        NoProblems(a);
        NoProblems(b);
    }

    [LiveServerFact]
    public async Task OfflinePc_CatchesUpWithEverythingWhenItComesBack()
    {
        var (a, b) = await TwoPcsAsync();
        a.Write("one.txt", "1");
        await a.SyncAsync();
        await b.SyncAsync();

        // B is switched off.
        await b.Engine.StopAsync();
        a.Write("two.txt", "2");
        a.Write("one.txt", "1 changed");
        Directory.CreateDirectory(a.PathOf("Photos"));
        a.Write("Photos/cat.jpg", "meow");
        await a.SyncAsync();
        b.Write("from B while offline.txt", "hello");

        // B starts again, from its saved state.
        await b.StartAsync();
        await b.SyncAsync();
        await a.SyncAsync();
        string[] expected = ["from B while offline.txt", "one.txt", "Photos/cat.jpg", "two.txt"];
        Assert.Equal(expected.Order(StringComparer.Ordinal), b.Files().Order(StringComparer.Ordinal));
        Assert.Equal(expected.Order(StringComparer.Ordinal), a.Files().Order(StringComparer.Ordinal));
        Assert.Equal("1 changed", b.Read("one.txt"));
    }

    [LiveServerFact]
    public async Task PausedPc_ChangesNothing_AndCatchesUpOnResume()
    {
        var (a, b) = await TwoPcsAsync();
        a.Write("keep.txt", "k");
        await a.SyncAsync();
        await b.SyncAsync();

        b.Engine.Pause("Paused by the user");
        File.Delete(a.PathOf("keep.txt"));
        await a.SyncAsync();
        b.Write("new on B.txt", "n");
        await b.SyncAsync();
        Assert.True(b.Has("keep.txt"));                 // a paused device never deletes
        Assert.DoesNotContain(await a.Cloud.ListAsync(null), i => i.Name == "new on B.txt"); // nor uploads
        Assert.Equal("paused", b.Engine.Status.State);

        b.Engine.Resume();
        await b.SyncAsync();
        Assert.False(b.Has("keep.txt"));
        Assert.Contains(await a.Cloud.ListAsync(null), i => i.Name == "new on B.txt");
    }

    [LiveServerFact]
    public async Task MissingVaultFolder_AndManyDeletions_NeverEmptyTheCloud()
    {
        var a = await NewPcAsync("PC-A", first: true);
        await a.StartAsync(massDeleteMinimum: 5);
        for (int i = 0; i < 8; i++) a.Write($"file{i}.txt", $"content {i}");
        await a.SyncAsync();
        Assert.Equal(8, (await a.Cloud.ListAsync(null)).Count);

        // The whole Vault folder disappears (deleted, or on a drive that is not connected).
        Directory.Move(a.Vault, a.Vault + ".away");
        await a.SyncAsync();
        Assert.Equal(8, (await a.Cloud.ListAsync(null)).Count);
        Assert.Contains(a.Engine.Status.Problems, p => p.Message.Contains("was not found"));
        Directory.Move(a.Vault + ".away", a.Vault);

        // Most files deleted at once (as ransomware or a mistake would): sync pauses instead.
        for (int i = 0; i < 6; i++) File.Delete(a.PathOf($"file{i}.txt"));
        await a.SyncAsync();
        Assert.True(a.Engine.Status.Paused);
        Assert.Equal(8, (await a.Cloud.ListAsync(null)).Count);

        // Resuming confirms it.
        a.Engine.Resume();
        await a.SyncAsync();
        Assert.Equal(2, (await a.Cloud.ListAsync(null)).Count);
    }

    [LiveServerFact]
    public async Task RestoringAnOldVersion_BringsItBackOnEveryPc()
    {
        var (a, b) = await TwoPcsAsync();
        a.Write("essay.txt", "good draft");
        await a.SyncAsync();
        a.Write("essay.txt", "ruined draft");
        await a.SyncAsync();
        await b.SyncAsync();
        Assert.Equal("ruined draft", b.Read("essay.txt"));

        var item = (await a.Cloud.ListAsync(null)).Single(i => i.Name == "essay.txt");
        var versions = await a.Cloud.ListVersionsAsync(item.ItemId);
        Assert.Equal(2, versions.Count);
        Assert.True(versions[0].IsCurrent);
        await a.Cloud.RestoreVersionAsync(item.ItemId, versions[1].VersionId);

        await a.SyncAsync();
        await b.SyncAsync();
        Assert.Equal("good draft", a.Read("essay.txt"));
        Assert.Equal("good draft", b.Read("essay.txt"));
        Assert.Equal(3, (await a.Cloud.ListVersionsAsync(item.ItemId)).Count);
    }

    [LiveServerFact]
    public async Task BackedUpFolder_GoesToTheCloudOneWay_AndIsNotCopiedIntoVaultFolders()
    {
        var (a, b) = await TwoPcsAsync();
        string docs = Path.Combine(_temp, "PC-A", "Protected", "Tax papers");
        Directory.CreateDirectory(Path.Combine(docs, "2026"));
        File.WriteAllText(Path.Combine(docs, "2026", "return.pdf"), "tax return");
        File.WriteAllText(Path.Combine(docs, "receipts.csv"), "a,b");

        await a.Engine.AddBackupFolderAsync(docs);
        await Assert.ThrowsAsync<InvalidOperationException>(() => a.Engine.AddBackupFolderAsync(Path.Combine(docs, "2026")));
        await a.SyncAsync();

        var top = await a.Cloud.ListAsync(null);
        var backups = Assert.Single(top, i => i.Name == "PC Backups");
        var pcFolder = Assert.Single(await a.Cloud.ListAsync(backups.ItemId));
        Assert.Equal("PC-A", pcFolder.Name);
        var tax = Assert.Single(await a.Cloud.ListAsync(pcFolder.ItemId));
        Assert.Equal("Tax papers", tax.Name);
        Assert.Equal(["2026", "receipts.csv"], (await a.Cloud.ListAsync(tax.ItemId)).Select(i => i.Name).ToArray());

        // Not copied into the other PC's Vault folder.
        await b.SyncAsync();
        Assert.Empty(b.Files());

        // Deleted from the cloud by mistake: the PC puts it back.
        var receipts = (await a.Cloud.ListAsync(tax.ItemId)).Single(i => i.Name == "receipts.csv");
        await b.Cloud.TrashAsync(receipts.ItemId);
        await a.SyncAsync();
        Assert.Contains(await a.Cloud.ListAsync(tax.ItemId), i => i.Name == "receipts.csv");
        Assert.True(File.Exists(Path.Combine(docs, "receipts.csv")));

        // A change on the PC becomes a new version; a deletion goes to the cloud trash.
        File.WriteAllText(Path.Combine(docs, "receipts.csv"), "a,b,c");
        File.SetLastWriteTimeUtc(Path.Combine(docs, "receipts.csv"), DateTime.UtcNow.AddMinutes(-1));
        File.Delete(Path.Combine(docs, "2026", "return.pdf"));
        await a.SyncAsync();
        var now = await a.Cloud.ListAsync(tax.ItemId);
        Assert.Equal(9, now.Single(i => i.Name == "receipts.csv").Size + 4);
        Assert.Empty(await a.Cloud.ListAsync(now.Single(i => i.Name == "2026").ItemId));

        // Stopping the backup keeps the cloud copy.
        var root = a.Engine.Status.Folders.Single(f => f.Kind == "backup");
        await a.Engine.RemoveBackupFolderAsync(root.RootId);
        await a.SyncAsync();
        Assert.Contains(await a.Cloud.ListAsync(tax.ItemId), i => i.Name == "receipts.csv");
        NoProblems(a);
    }

    [LiveServerFact]
    public async Task FirstSyncWithFilesAlreadyOnBothPcs_MatchesThemWithoutCopies()
    {
        var a = await NewPcAsync("PC-A", first: true);
        var b = await NewPcAsync("PC-B", first: false);
        byte[] photo = RandomNumberGenerator.GetBytes(5 * 1024 * 1024); // more than one chunk
        Directory.CreateDirectory(Path.Combine(a.Vault, "Photos"));
        Directory.CreateDirectory(Path.Combine(b.Vault, "Photos"));
        File.WriteAllBytes(a.PathOf("Photos/trip.jpg"), photo);
        File.WriteAllBytes(b.PathOf("Photos/trip.jpg"), photo);
        File.SetLastWriteTimeUtc(a.PathOf("Photos/trip.jpg"), DateTime.UtcNow.AddMinutes(-1));

        await a.StartAsync();
        await a.SyncAsync();
        await b.StartAsync();
        await b.SyncAsync();
        await a.SyncAsync();

        Assert.Equal(["Photos/trip.jpg"], b.Files());
        Assert.Equal(photo, File.ReadAllBytes(b.PathOf("Photos/trip.jpg")));
        Assert.Single(await a.Cloud.ListAsync(null)); // one Photos folder, not two
        Assert.Equal(0, b.Engine.Status.Uploaded);
        Assert.Equal(0, b.Engine.Status.Downloaded);
    }

    [LiveServerFact]
    public async Task WithRealtime_AChangeReachesTheOtherPcWithinTenSeconds()
    {
        var (a, b) = await TwoPcsAsync(auto: true);
        await Task.Delay(1500); // both connected and idle

        var started = DateTime.UtcNow;
        Directory.CreateDirectory(a.Vault);
        File.WriteAllText(a.PathOf("live.txt"), "hello from A");
        while (!b.Has("live.txt") && DateTime.UtcNow - started < TimeSpan.FromSeconds(10)) await Task.Delay(100);
        Assert.True(b.Has("live.txt"), "The file did not reach the other PC within 10 seconds (FR-SYNC-02).");
        Assert.True(b.Engine.Status.RealtimeConnected);

        // And back, through realtime (polling is once a minute).
        File.WriteAllText(b.PathOf("reply.txt"), "hi A");
        started = DateTime.UtcNow;
        while (!a.Has("reply.txt") && DateTime.UtcNow - started < TimeSpan.FromSeconds(10)) await Task.Delay(100);
        Assert.True(a.Has("reply.txt"));
    }
}
