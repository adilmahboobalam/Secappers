// What the sync engine remembers between runs, per signed-in user:
//  - the cloud as last seen (from the change feed),
//  - for every synced folder, the state of each item when it was last in step with the cloud.
// Comparing those with the folder on disk tells what changed where.
using System.Text.Json;
using System.Text.Json.Serialization;
using SecApper.Cloud;

namespace SecApper.Sync;

public enum SyncRootKind
{
    /// <summary>The Secapper Vault folder: two-way sync with the whole vault (FR-SYNC-01).</summary>
    Vault,

    /// <summary>A protected folder backed up to the cloud: one-way, the PC is the source (FR-SYNC-08).</summary>
    Backup,
}

public sealed class SyncRoot
{
    public string RootId { get; set; } = Guid.NewGuid().ToString();
    public SyncRootKind Kind { get; set; }
    public string LocalPath { get; set; } = "";

    /// <summary>Cloud folder it maps to; null for the Vault folder (the vault's top level).</summary>
    public string? CloudFolderId { get; set; }
}

/// <summary>An item as it was when last in step with the cloud.</summary>
internal sealed class BaseEntry
{
    public string ItemId { get; set; } = "";
    public bool IsFolder { get; set; }
    public string? VersionId { get; set; }
    public long Size { get; set; }
    public long MtimeTicks { get; set; }

    /// <summary>SHA-256 of the plaintext (hex), used to spot real edits and renamed files.</summary>
    public string? Sha256 { get; set; }
}

/// <summary>An item as the cloud last reported it (names already decrypted).</summary>
internal sealed class CloudEntry
{
    public string? ParentId { get; set; }
    public bool IsFolder { get; set; }
    public string Name { get; set; } = "";
    public bool NameUnreadable { get; set; }
    public string? VersionId { get; set; }
    public long Size { get; set; }
    public string? DedupHash { get; set; }
    public bool InTrash { get; set; }

    /// <summary>A folder with its own password (FR-LCK-02): kept as an empty folder on the PC.</summary>
    public bool Locked { get; set; }

    /// <summary>Inside a locked folder: never copied to the PC (spec 6.4).</summary>
    public bool InLockedFolder { get; set; }

    public static CloudEntry From(VaultItem i) => new()
    {
        ParentId = i.ParentId,
        IsFolder = i.Type == "folder",
        Name = i.Name,
        NameUnreadable = i.NameUnreadable,
        VersionId = i.CurrentVersionId,
        Size = i.Size,
        DedupHash = i.DedupHash,
        InTrash = i.DeletedAt is not null,
        Locked = i.Locked,
        InLockedFolder = i.LockId is not null,
    };
}

internal sealed class SyncState
{
    public int FormatVersion { get; set; } = 1;
    public string UserId { get; set; } = "";

    /// <summary>Last change applied from the feed; -1 means "list the whole vault first".</summary>
    public long LastSeq { get; set; } = -1;

    public bool Paused { get; set; }
    public string? PausedReason { get; set; }

    /// <summary>Paused because many files were deleted at once; resuming confirms the deletion.</summary>
    public bool PendingMassDelete { get; set; }

    /// <summary>The next pass may delete many files (the user resumed after a mass-deletion pause).</summary>
    public bool AllowMassDelete { get; set; }
    public List<SyncRoot> Roots { get; set; } = [];
    public Dictionary<string, CloudEntry> Cloud { get; set; } = [];

    /// <summary>Per root ID: relative path → base entry.</summary>
    public Dictionary<string, Dictionary<string, BaseEntry>> Base { get; set; } = [];

    [JsonIgnore]
    public string FilePath { get; private set; } = "";

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() },
    };

    public Dictionary<string, BaseEntry> BaseOf(SyncRoot root)
    {
        if (!Base.TryGetValue(root.RootId, out var map)) Base[root.RootId] = map = new(PathRules.Comparer);
        return map;
    }

    public static SyncState Load(string filePath, string userId)
    {
        SyncState? state = null;
        if (File.Exists(filePath))
        {
            try
            {
                state = JsonSerializer.Deserialize<SyncState>(File.ReadAllText(filePath), Json);
            }
            catch (JsonException)
            {
                // A damaged state file is rebuilt from the cloud and the folders: nothing is lost,
                // files are matched by content instead of by memory.
                state = null;
            }
        }
        if (state is null || state.UserId != userId || state.FormatVersion != 1) state = new SyncState { UserId = userId };
        // Path keys are compared without case; the comparer is not stored in the file.
        state.Base = state.Base.ToDictionary(kv => kv.Key, kv => new Dictionary<string, BaseEntry>(kv.Value, PathRules.Comparer));
        state.FilePath = filePath;
        return state;
    }

    /// <summary>Writes the state so that a crash leaves either the old or the new file.</summary>
    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        string tmp = FilePath + ".new";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
        File.Move(tmp, FilePath, overwrite: true);
    }
}
