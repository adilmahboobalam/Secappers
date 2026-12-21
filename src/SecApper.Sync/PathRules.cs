// Relative paths, file names and what is left out of sync.
// Paths inside a sync folder are kept relative, with '/' between parts, and compared without
// regard to case, like Windows does.
namespace SecApper.Sync;

internal static class PathRules
{
    /// <summary>Top-level cloud folder holding protected-folder backups; never synced into a Vault folder.</summary>
    public const string BackupsFolderName = "PC Backups";

    public static readonly StringComparer Comparer = StringComparer.OrdinalIgnoreCase;

    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    private static readonly char[] InvalidChars = Path.GetInvalidFileNameChars();

    /// <summary>A name that is valid on Windows for a cloud name (which may come from a phone).</summary>
    public static string LocalName(string cloudName)
    {
        var chars = cloudName.Select(c => Array.IndexOf(InvalidChars, c) >= 0 ? '_' : c).ToArray();
        string name = new string(chars).TrimEnd('.', ' ');
        if (name.Length == 0) name = "_";
        string stem = Path.GetFileNameWithoutExtension(name);
        if (ReservedNames.Contains(stem)) name = stem + "_" + Path.GetExtension(name);
        return name;
    }

    /// <summary>Files that editors and Windows create and that should not be synced.</summary>
    public static bool IsIgnored(string name) =>
        name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("thumbs.db", StringComparison.OrdinalIgnoreCase) ||
        name.Equals(".DS_Store", StringComparison.Ordinal) ||
        name.StartsWith("~$", StringComparison.Ordinal) ||
        name.StartsWith(".~lock.", StringComparison.Ordinal) ||
        name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".crdownload", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".partial", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".secapper-download", StringComparison.OrdinalIgnoreCase);

    /// <summary>"report (conflicted copy — DESKTOP-1, 2027-03-02).docx" (FR-SYNC-05).</summary>
    public static string ConflictedName(string name, string deviceName, DateTimeOffset when)
    {
        string ext = Path.GetExtension(name);
        string stem = name[..^ext.Length];
        return LocalName($"{stem} (conflicted copy \u2014 {deviceName}, {when.ToLocalTime():yyyy-MM-dd}){ext}");
    }

    /// <summary>"name (2).ext", "name (3).ext"… for the n-th item with the same name in a folder.</summary>
    public static string Numbered(string name, int n)
    {
        string ext = Path.GetExtension(name);
        return $"{name[..^ext.Length]} ({n}){ext}";
    }

    public static string Combine(string parent, string name) => parent.Length == 0 ? name : parent + "/" + name;

    public static string Parent(string rel)
    {
        int i = rel.LastIndexOf('/');
        return i < 0 ? "" : rel[..i];
    }

    public static string Name(string rel) => rel[(rel.LastIndexOf('/') + 1)..];

    public static int Depth(string rel) => rel.Count(c => c == '/');

    public static bool IsInside(string rel, string folder) =>
        folder.Length == 0 || rel.StartsWith(folder + "/", StringComparison.OrdinalIgnoreCase);

    public static string ToLocal(string root, string rel) =>
        rel.Length == 0 ? root : Path.Combine(root, rel.Replace('/', Path.DirectorySeparatorChar));
}
