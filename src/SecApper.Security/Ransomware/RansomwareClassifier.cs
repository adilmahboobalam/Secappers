using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace SecApper.Security.Ransomware;

/// <summary>
/// Features of one window of file activity (FR-AI-03). Same definitions as the reference in
/// ai/secapper_ai/ransomware_features.py; ai/models/ransomware-vectors.json keeps the two equal.
/// </summary>
public static class RansomwareFeatures
{
    public const int SampleBytes = 4096;
    public const int MaxSamples = 20;
    private const int MinEntropySample = 256;
    private const double HighEntropy = 7.2;

    public static readonly string[] Names =
    {
        "log_events", "created_ratio", "changed_ratio", "deleted_ratio", "renamed_ratio", "log_distinct_files",
        "log_distinct_dirs", "events_per_second", "ext_change_ratio", "suspicious_ext_ratio", "high_entropy_ratio",
        "mean_entropy", "header_mismatch_ratio",
    };

    public static readonly HashSet<string> SuspiciousExtensions = new(StringComparer.Ordinal)
    {
        ".locked", ".crypto", ".crypted", ".enc", ".crypt", ".wncry", ".stop", ".djvu",
        ".lockbit", ".blackcat", ".makop", ".phobos", ".mallox", ".medusa", ".akira",
        ".ransom", ".payme", ".vault", ".thor", ".locky", ".cerber", ".zepto",
    };

    private static readonly HashSet<string> Compressed = new(StringComparer.Ordinal)
    {
        ".zip", ".7z", ".rar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".cab", ".jar", ".apk", ".msi",
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".heif", ".avif",
        ".mp3", ".m4a", ".aac", ".ogg", ".opus", ".flac", ".mp4", ".m4v", ".mov", ".avi", ".mkv", ".webm",
        ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub",
        ".woff", ".woff2", ".pack", ".nupkg", ".vsix", ".whl",
    };

    private static readonly Dictionary<string, byte[][]> Signatures = new(StringComparer.Ordinal)
    {
        [".pdf"] = new[] { "%PDF"u8.ToArray() },
        [".png"] = new[] { new byte[] { 0x89, (byte)'P', (byte)'N', (byte)'G' } },
        [".jpg"] = new[] { new byte[] { 0xFF, 0xD8, 0xFF } },
        [".jpeg"] = new[] { new byte[] { 0xFF, 0xD8, 0xFF } },
        [".gif"] = new[] { "GIF8"u8.ToArray() },
        [".bmp"] = new[] { "BM"u8.ToArray() },
        [".webp"] = new[] { "RIFF"u8.ToArray() },
        [".zip"] = new[] { "PK"u8.ToArray() },
        [".docx"] = new[] { "PK"u8.ToArray() },
        [".xlsx"] = new[] { "PK"u8.ToArray() },
        [".pptx"] = new[] { "PK"u8.ToArray() },
        [".odt"] = new[] { "PK"u8.ToArray() },
        [".jar"] = new[] { "PK"u8.ToArray() },
        [".apk"] = new[] { "PK"u8.ToArray() },
        [".epub"] = new[] { "PK"u8.ToArray() },
        [".7z"] = new[] { new byte[] { (byte)'7', (byte)'z', 0xBC, 0xAF } },
        [".rar"] = new[] { "Rar!"u8.ToArray() },
        [".gz"] = new[] { new byte[] { 0x1F, 0x8B } },
        [".exe"] = new[] { "MZ"u8.ToArray() },
        [".dll"] = new[] { "MZ"u8.ToArray() },
    };

    private static readonly HashSet<string> Ftyp = new(StringComparer.Ordinal) { ".mp4", ".mov", ".m4a", ".heic" };

    public static string Extension(string path)
    {
        string name = path.Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];
        int dot = name.LastIndexOf('.');
        if (dot < 0 || dot == name.Length - 1) return "";
        return name[dot..].ToLowerInvariant();
    }

    private static string ParentDir(string path)
    {
        string p = path.Replace('\\', '/');
        int slash = p.LastIndexOf('/');
        return slash >= 0 ? p[..slash].ToLowerInvariant() : "";
    }

    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0;
        Span<int> counts = stackalloc int[256];
        foreach (byte b in data) counts[b]++;
        double h = 0;
        double n = data.Length;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = counts[i] / n;
            h -= p * Math.Log2(p);
        }
        return h;
    }

    /// <summary>True/false when the type has a known signature; null otherwise or when too short.</summary>
    public static bool? HeaderMatches(string ext, ReadOnlySpan<byte> data)
    {
        if (data.Length < 8) return null;
        if (Ftyp.Contains(ext)) return data.Slice(4, 4).SequenceEqual("ftyp"u8);
        if (!Signatures.TryGetValue(ext, out var sigs)) return null;
        foreach (var sig in sigs)
        {
            if (data.StartsWith(sig)) return true;
        }
        return false;
    }

    /// <summary>The files to read: most recently written or renamed, up to <see cref="MaxSamples"/>.</summary>
    public static List<string> SamplePaths(IReadOnlyList<FileActivityEvent> events)
    {
        var chosen = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = events.Count - 1; i >= 0 && chosen.Count < MaxSamples; i--)
        {
            var e = events[i];
            if (e.ChangeType == WatcherChangeTypes.Deleted) continue;
            if (seen.Add(e.FilePath.ToLowerInvariant())) chosen.Add(e.FilePath);
        }
        return chosen;
    }

    /// <summary>First bytes of a file, or null if it cannot be read (gone, or locked by another process).</summary>
    public static byte[]? ReadSample(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.None);
            var buffer = new byte[SampleBytes];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = fs.Read(buffer, total, buffer.Length - total);
                if (read == 0) break;
                total += read;
            }
            return buffer[..total];
        }
        catch
        {
            return null;
        }
    }

    /// <param name="events">Events in time order.</param>
    /// <param name="sample">Reads the first bytes of a file; null when unavailable.</param>
    public static double[] Compute(IReadOnlyList<FileActivityEvent> events, Func<string, byte[]?> sample)
    {
        int n = events.Count;
        var f = new double[Names.Length];
        if (n == 0) return f;

        int created = 0, changed = 0, deleted = 0, renamed = 0, extChanges = 0;
        var files = new HashSet<string>(StringComparer.Ordinal);
        var dirs = new HashSet<string>(StringComparer.Ordinal);
        DateTime min = DateTime.MaxValue, max = DateTime.MinValue;
        foreach (var e in events)
        {
            switch (e.ChangeType)
            {
                case WatcherChangeTypes.Created: created++; break;
                case WatcherChangeTypes.Changed: changed++; break;
                case WatcherChangeTypes.Deleted: deleted++; break;
                case WatcherChangeTypes.Renamed:
                    renamed++;
                    if (e.OldFilePath != null && Extension(e.OldFilePath) != Extension(e.FilePath)) extChanges++;
                    break;
            }
            files.Add(e.FilePath.ToLowerInvariant());
            dirs.Add(ParentDir(e.FilePath));
            if (e.Timestamp < min) min = e.Timestamp;
            if (e.Timestamp > max) max = e.Timestamp;
        }
        double span = (max - min).Ticks / (double)TimeSpan.TicksPerSecond;
        int suspicious = files.Count(p => SuspiciousExtensions.Contains(Extension(p)));

        var entropies = new List<double>();
        int high = 0, eligibleEntropy = 0, mismatched = 0, eligibleHeader = 0;
        foreach (string path in SamplePaths(events))
        {
            byte[]? raw = sample(path);
            if (raw == null) continue;
            ReadOnlySpan<byte> data = raw.AsSpan(0, Math.Min(raw.Length, SampleBytes));
            string ext = Extension(path);
            if (data.Length >= MinEntropySample)
            {
                double h = Entropy(data);
                entropies.Add(h);
                if (!Compressed.Contains(ext))
                {
                    eligibleEntropy++;
                    if (h >= HighEntropy) high++;
                }
            }
            bool? match = HeaderMatches(ext, data);
            if (match != null)
            {
                eligibleHeader++;
                if (match == false) mismatched++;
            }
        }

        f[0] = Math.Log(1.0 + n);
        f[1] = created / (double)n;
        f[2] = changed / (double)n;
        f[3] = deleted / (double)n;
        f[4] = renamed / (double)n;
        f[5] = Math.Log(1.0 + files.Count);
        f[6] = Math.Log(1.0 + dirs.Count);
        f[7] = n / Math.Max(1.0, span);
        f[8] = renamed > 0 ? extChanges / (double)renamed : 0;
        f[9] = suspicious / (double)files.Count;
        f[10] = eligibleEntropy > 0 ? high / (double)eligibleEntropy : 0;
        f[11] = entropies.Count > 0 ? entropies.Sum() / entropies.Count / 8.0 : 0;
        f[12] = eligibleHeader > 0 ? mismatched / (double)eligibleHeader : 0;
        return f;
    }

    /// <summary>Plain-language reasons for the signals that stand out (FR-AI-08).</summary>
    public static List<string> Describe(double[] f)
    {
        var reasons = new List<string>();
        if (f[10] >= 0.5) reasons.Add($"{f[10]:P0} of the changed files now look encrypted (random content)");
        if (f[12] >= 0.3) reasons.Add($"{f[12]:P0} of files no longer match their type (for example a .pdf that is not a PDF)");
        if (f[8] >= 0.5) reasons.Add($"{f[8]:P0} of renames changed the file extension");
        if (f[9] > 0) reasons.Add("Files have extensions used by ransomware");
        if (f[7] >= 10) reasons.Add($"{f[7]:F0} file events per second");
        return reasons;
    }
}

/// <summary>
/// The trained gradient-boosted trees (ai/secapper_ai/train_ransomware.py), shipped as an embedded
/// JSON file. p = sigmoid(init + learningRate × Σ leaf values).
/// </summary>
public sealed class RansomwareClassifier
{
    private sealed record Tree(int[] Feature, double[] Threshold, int[] Left, int[] Right, double[] Value);

    private readonly Tree[] _trees;
    private readonly double _init;
    private readonly double _learningRate;

    public double HighThreshold { get; }
    public double CriticalThreshold { get; }
    public string TrainedAt { get; }

    private RansomwareClassifier(Tree[] trees, double init, double learningRate, double high, double critical, string trainedAt)
    {
        _trees = trees;
        _init = init;
        _learningRate = learningRate;
        HighThreshold = high;
        CriticalThreshold = critical;
        TrainedAt = trainedAt;
    }

    public static RansomwareClassifier Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.GetProperty("format").GetString() != "secapper-gbt-1") throw new InvalidDataException("Unknown model format.");
        var names = root.GetProperty("features").EnumerateArray().Select(e => e.GetString()).ToArray();
        if (!names.SequenceEqual(RansomwareFeatures.Names)) throw new InvalidDataException("The model's features do not match this app.");
        var trees = root.GetProperty("trees").EnumerateArray().Select(t => new Tree(
            t.GetProperty("feature").EnumerateArray().Select(x => x.GetInt32()).ToArray(),
            t.GetProperty("threshold").EnumerateArray().Select(x => x.GetDouble()).ToArray(),
            t.GetProperty("left").EnumerateArray().Select(x => x.GetInt32()).ToArray(),
            t.GetProperty("right").EnumerateArray().Select(x => x.GetInt32()).ToArray(),
            t.GetProperty("value").EnumerateArray().Select(x => x.GetDouble()).ToArray())).ToArray();
        var th = root.GetProperty("thresholds");
        return new RansomwareClassifier(trees, root.GetProperty("init").GetDouble(), root.GetProperty("learningRate").GetDouble(),
            th.GetProperty("high").GetDouble(), th.GetProperty("critical").GetDouble(), root.GetProperty("trainedAt").GetString() ?? "");
    }

    private static readonly Lazy<RansomwareClassifier?> _shipped = new(() =>
    {
        try
        {
            using var stream = typeof(RansomwareClassifier).Assembly.GetManifestResourceStream("SecApper.Security.Ransomware.ransomware-model.json");
            if (stream == null) return null;
            using var reader = new StreamReader(stream);
            return Parse(reader.ReadToEnd());
        }
        catch
        {
            return null;
        }
    });

    /// <summary>The model built into the app, or null if it could not be loaded (the rules then decide).</summary>
    public static RansomwareClassifier? Shipped => _shipped.Value;

    public double Predict(double[] x)
    {
        double raw = _init;
        foreach (var t in _trees)
        {
            int node = 0;
            while (t.Left[node] != -1)
            {
                node = x[t.Feature[node]] <= t.Threshold[node] ? t.Left[node] : t.Right[node];
            }
            raw += _learningRate * t.Value[node];
        }
        return 1.0 / (1.0 + Math.Exp(-raw));
    }
}
