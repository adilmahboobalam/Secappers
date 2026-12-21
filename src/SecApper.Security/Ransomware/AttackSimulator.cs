// A safe ransomware test (FR-RAN-07): makes its own test folder of sample files, watches it like a
// protected folder, then overwrites those sample files with random bytes and renames them, as
// ransomware would. Nothing outside the test folder is touched, and the folder is deleted afterwards.
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using SecApper.Security.Models;

namespace SecApper.Security.Ransomware;

public sealed record SimulationResult(
    bool Detected, double SecondsToDetect, int Score, string Level, IReadOnlyList<string> Indicators,
    int FilesInFolder, int FilesAttacked, string TestFolder);

public static class AttackSimulator
{
    /// <summary>Folder IDs of simulations start with this; the app does not lock anything for them.</summary>
    public const string FolderIdPrefix = "simulation:";

    public static bool IsSimulation(string folderId) => folderId.StartsWith(FolderIdPrefix, StringComparison.Ordinal);

    public static string DefaultRoot => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecApper", "Attack simulation");

    public static async Task<SimulationResult> RunAsync(
        IRansomwareProtectionService protection, string? root = null, int fileCount = 40,
        TimeSpan? timeout = null, CancellationToken ct = default)
    {
        string folder = Path.Combine(root ?? DefaultRoot, DateTime.Now.ToString("yyyyMMdd-HHmmss"));
        Directory.CreateDirectory(folder);
        string id = FolderIdPrefix + Guid.NewGuid().ToString("N");
        var detected = new TaskCompletionSource<ThreatAlert>(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnThreat(object? _, ThreatAlert a)
        {
            if (a.FolderId == id) detected.TrySetResult(a);
        }

        protection.ThreatDetected += OnThreat;
        int attacked = 0;
        try
        {
            for (int i = 0; i < fileCount; i++)
                await File.WriteAllTextAsync(Path.Combine(folder, $"Sample document {i + 1}.txt"), SampleText(i), ct);
            await Task.Delay(600, ct); // let the creation events pass before watching

            protection.StartMonitoringFolder(new FolderRecord { Id = id, FolderPath = folder, FolderName = "Attack simulation" });
            await Task.Delay(300, ct);

            var sw = Stopwatch.StartNew();
            var limit = timeout ?? TimeSpan.FromSeconds(15);
            foreach (var path in Directory.GetFiles(folder, "*.txt"))
            {
                if (detected.Task.IsCompleted || sw.Elapsed > limit) break;
                await File.WriteAllBytesAsync(path, RandomNumberGenerator.GetBytes(8000), ct);
                File.Move(path, path + ".x7f2a");
                attacked++;
                await Task.Delay(20, ct);
            }
            var winner = await Task.WhenAny(detected.Task, Task.Delay(limit - sw.Elapsed > TimeSpan.Zero ? limit - sw.Elapsed : TimeSpan.Zero, ct));
            sw.Stop();
            if (winner == detected.Task)
            {
                var a = detected.Task.Result;
                return new SimulationResult(true, Math.Round(sw.Elapsed.TotalSeconds, 2), a.Assessment.Score, a.Assessment.Level.ToString(),
                    a.Assessment.Indicators, fileCount, attacked, folder);
            }
            return new SimulationResult(false, Math.Round(sw.Elapsed.TotalSeconds, 2), 0, "None", [], fileCount, attacked, folder);
        }
        finally
        {
            protection.ThreatDetected -= OnThreat;
            protection.StopMonitoringFolder(id);
            try { Directory.Delete(folder, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static string SampleText(int seed)
    {
        var words = "the report of project invoice meeting notes plan budget family holiday lecture".Split(' ');
        var rng = new Random(seed);
        var sb = new StringBuilder();
        while (sb.Length < 8000) sb.Append(words[rng.Next(words.Length)]).Append(' ');
        return sb.ToString(0, 8000);
    }
}
