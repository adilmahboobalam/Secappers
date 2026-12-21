// The ransomware classifier on the PC (FR-AI-03): same answers as the Python reference, and on a
// real folder a simulated attack is caught quickly while ordinary work is not flagged.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using SecApper.Security.Models;
using SecApper.Security.Ransomware;
using Xunit;
using Xunit.Abstractions;

namespace SecApper.FolderLocker.Tests;

public class RansomwareClassifierTests
{
    [Fact]
    public void ShippedModelLoads()
    {
        var model = RansomwareClassifier.Shipped;
        Assert.NotNull(model);
        Assert.Equal(0.6, model!.HighThreshold);
        Assert.Equal(0.9, model.CriticalThreshold);
        Assert.True(new ThreatScoringService().ModelLoaded);
    }

    [Fact]
    public void FeaturesAndProbabilitiesMatchThePythonReference()
    {
        var root = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "ransomware-vectors.json"))).RootElement;
        var model = RansomwareClassifier.Shipped!;
        var start = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        int count = 0;
        foreach (var v in root.GetProperty("vectors").EnumerateArray())
        {
            var events = v.GetProperty("events").EnumerateArray().Select(e => new FileActivityEvent(
                @"C:\Users\u",
                e.GetProperty("path").GetString()!,
                e.GetProperty("type").GetString() switch
                {
                    "created" => WatcherChangeTypes.Created,
                    "changed" => WatcherChangeTypes.Changed,
                    "deleted" => WatcherChangeTypes.Deleted,
                    _ => WatcherChangeTypes.Renamed,
                },
                start.AddTicks((long)Math.Round(e.GetProperty("t").GetDouble() * TimeSpan.TicksPerSecond)),
                e.TryGetProperty("oldPath", out var old) ? old.GetString() : null)).ToList();
            var samples = v.GetProperty("samples").EnumerateObject().ToDictionary(p => p.Name, p => Convert.FromBase64String(p.Value.GetString()!));
            double[] f = RansomwareFeatures.Compute(events, path => samples.TryGetValue(path, out var b) ? b : null);
            double[] expected = v.GetProperty("features").EnumerateArray().Select(x => x.GetDouble()).ToArray();
            string scenario = v.GetProperty("scenario").GetString()!;
            for (int i = 0; i < f.Length; i++)
            {
                Assert.True(Math.Abs(f[i] - expected[i]) < 1e-9, $"{scenario}: {RansomwareFeatures.Names[i]} = {f[i]}, expected {expected[i]}");
            }
            Assert.True(Math.Abs(model.Predict(expected) - v.GetProperty("probability").GetDouble()) < 1e-9, scenario);
            count++;
        }
        Assert.True(count >= 10);
    }

    [Theory]
    [InlineData("C:/a/Report.PDF", ".pdf")]
    [InlineData(@"C:\a\archive.tar.gz", ".gz")]
    [InlineData("C:/a/.gitignore", ".gitignore")]
    [InlineData("C:/a/noext", "")]
    [InlineData("C:/a/trailing.", "")]
    [InlineData("C:/dir.d/file", "")]
    public void ExtensionRuleMatchesPython(string path, string ext) => Assert.Equal(ext, RansomwareFeatures.Extension(path));
}

/// <summary>Real files, a real FileSystemWatcher and the shipped model.</summary>
public sealed class RansomwareEndToEndTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secapper-rw-" + Guid.NewGuid().ToString("N"));
    private readonly ConcurrentQueue<FileActivityEvent> _events = new();
    private readonly FileSystemWatcher _watcher;
    private readonly ITestOutputHelper _output;

    public RansomwareEndToEndTests(ITestOutputHelper output)
    {
        _output = output;
        Directory.CreateDirectory(_dir);
        _watcher = new FileSystemWatcher(_dir)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
            InternalBufferSize = 64 * 1024,
        };
        _watcher.Changed += (_, e) => Add(e.FullPath, e.ChangeType);
        _watcher.Created += (_, e) => Add(e.FullPath, e.ChangeType);
        _watcher.Deleted += (_, e) => Add(e.FullPath, e.ChangeType);
        _watcher.Renamed += (_, e) => Add(e.FullPath, e.ChangeType, e.OldFullPath);
    }

    private void Add(string path, WatcherChangeTypes type, string? old = null) =>
        _events.Enqueue(new FileActivityEvent(_dir, path, type, DateTime.UtcNow, old));

    private static string Words(int bytes)
    {
        var words = "the report of project invoice meeting notes plan budget family holiday lecture".Split(' ');
        var sb = new StringBuilder();
        var rng = new Random(1);
        while (sb.Length < bytes) sb.Append(words[rng.Next(words.Length)]).Append(' ');
        return sb.ToString(0, bytes);
    }

    private void Seed(int count)
    {
        for (int i = 0; i < count; i++) File.WriteAllText(Path.Combine(_dir, $"document {i}.txt"), Words(8000));
        Thread.Sleep(300);
        _events.Clear();
    }

    /// <summary>Scores like the monitor does: every second, over the last 10 seconds of events.</summary>
    private ThreatAssessment? WatchUntilAlert(TimeSpan max, out TimeSpan elapsed)
    {
        var scorer = new ThreatScoringService();
        var window = new List<FileActivityEvent>();
        var sw = Stopwatch.StartNew();
        ThreatAssessment? last = null;
        while (sw.Elapsed < max)
        {
            Thread.Sleep(250);
            while (_events.TryDequeue(out var e)) window.Add(e);
            window.RemoveAll(e => e.Timestamp < DateTime.UtcNow.AddSeconds(-10));
            if (window.Count == 0) continue;
            last = scorer.EvaluateEvents(window, new ProtectionPolicy());
            if (last.Score >= 50)
            {
                elapsed = sw.Elapsed;
                return last;
            }
        }
        elapsed = sw.Elapsed;
        return last is { Score: >= 50 } ? last : null;
    }

    [Fact]
    public void SimulatedAttackIsCaughtWithinFiveSeconds()
    {
        Seed(40);
        _watcher.EnableRaisingEvents = true;
        var attack = new Thread(() =>
        {
            // Harmless stand-in for ransomware: overwrite our own test files with random bytes and rename them.
            foreach (var path in Directory.GetFiles(_dir, "*.txt"))
            {
                File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(8000));
                File.Move(path, path + ".x7f2a");
                Thread.Sleep(20);
            }
        });
        attack.Start();
        var alert = WatchUntilAlert(TimeSpan.FromSeconds(8), out var elapsed);
        attack.Join();

        Assert.NotNull(alert);
        _output.WriteLine($"Detected after {elapsed.TotalSeconds:F2} s (model probability {alert!.ModelProbability:F2})");
        Assert.True(elapsed < TimeSpan.FromSeconds(5), $"detected after {elapsed.TotalSeconds:F1} s");
        Assert.True(alert!.ModelProbability >= 0.6);
        Assert.Contains(alert.Indicators, i => i.StartsWith("AI model:"));
    }

    [Fact]
    public void OrdinaryWorkIsNotFlagged()
    {
        Seed(5);
        _watcher.EnableRaisingEvents = true;
        var rng = new Random(2);
        // An unzip of text files, a photo import and an Office-style save.
        for (int i = 0; i < 60; i++) File.WriteAllText(Path.Combine(_dir, $"notes {i}.md"), Words(3000));
        for (int i = 0; i < 40; i++)
        {
            var jpg = new byte[20000];
            rng.NextBytes(jpg);
            jpg[0] = 0xFF; jpg[1] = 0xD8; jpg[2] = 0xFF; jpg[3] = 0xE1;
            File.WriteAllBytes(Path.Combine(_dir, $"IMG_{1000 + i}.jpg"), jpg);
        }
        string doc = Path.Combine(_dir, "report.docx");
        var docx = new byte[30000];
        rng.NextBytes(docx);
        docx[0] = (byte)'P'; docx[1] = (byte)'K';
        File.WriteAllBytes(Path.Combine(_dir, "~WRL0001.tmp"), docx);
        File.Move(Path.Combine(_dir, "~WRL0001.tmp"), doc);

        var alert = WatchUntilAlert(TimeSpan.FromSeconds(3), out _);
        Assert.Null(alert);
    }

    public void Dispose()
    {
        _watcher.Dispose();
        try { Directory.Delete(_dir, true); } catch { }
    }
}
