using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using SecApper.Security.Models;

namespace SecApper.Security.Ransomware;

/// <summary>
/// Scores a window of file activity. The trained classifier (FR-AI-03) decides whether to alert;
/// the fixed rules explain the alert, and decide on their own only if the model cannot be loaded.
/// A known ransomware extension is still enough for a High alert by itself.
/// </summary>
public class ThreatScoringService : IThreatScoringService
{
    private readonly RansomwareClassifier? _model;
    private readonly Func<string, byte[]?> _sample;

    public ThreatScoringService() : this(RansomwareClassifier.Shipped, RansomwareFeatures.ReadSample) { }

    public ThreatScoringService(RansomwareClassifier? model, Func<string, byte[]?> sample)
    {
        _model = model;
        _sample = sample;
    }

    /// <summary>False when the app runs on the rules alone.</summary>
    public bool ModelLoaded => _model != null;

    private static readonly HashSet<string> SuspiciousExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".locked", ".crypto", ".crypted", ".enc", ".crypt", ".wncry", ".stop", ".djvu",
        ".lockbit", ".blackcat", ".makop", ".phobos", ".mallox", ".medusa", ".akira",
        ".ransom", ".payme", ".vault", ".thor", ".locky", ".cerber", ".zepto"
    };

    public ThreatAssessment EvaluateEvents(IEnumerable<FileActivityEvent> events, ProtectionPolicy policy)
    {
        var eventList = events.ToList();
        if (eventList.Count == 0)
        {
            return new ThreatAssessment(0, ThreatLevel.Low, new List<string>(), 0);
        }

        int score = 0;
        bool knownExtension = false;
        var indicators = new List<string>();
        var affectedFiles = eventList.Select(e => e.FilePath).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        int affectedCount = affectedFiles.Count;

        // 1. Check for known ransomware extensions
        if (policy.ExtensionChangeProtection)
        {
            var suspiciousFileMatches = eventList.Where(e =>
            {
                string ext = Path.GetExtension(e.FilePath);
                return !string.IsNullOrEmpty(ext) && SuspiciousExtensions.Contains(ext);
            }).ToList();

            if (suspiciousFileMatches.Count > 0)
            {
                score += 50;
                knownExtension = true;
                indicators.Add($"Detected {suspiciousFileMatches.Count} file(s) with known ransomware extension(s) ({Path.GetExtension(suspiciousFileMatches[0].FilePath)})");
            }
        }

        // 2. Check for mass modifications
        int modCount = eventList.Count(e => e.ChangeType == WatcherChangeTypes.Changed);
        if (modCount >= policy.MassModificationThreshold)
        {
            score += 35;
            indicators.Add($"Mass file modification detected: {modCount} change events (threshold: {policy.MassModificationThreshold})");
        }

        // 3. Check for mass deletions
        if (policy.DeleteProtection)
        {
            int delCount = eventList.Count(e => e.ChangeType == WatcherChangeTypes.Deleted);
            if (delCount >= 10)
            {
                score += 35;
                indicators.Add($"Mass deletion detected: {delCount} files deleted rapidly");
            }
        }

        // 4. Check for mass renames
        if (policy.RenameProtection)
        {
            int renameCount = eventList.Count(e => e.ChangeType == WatcherChangeTypes.Renamed);
            if (renameCount >= 10)
            {
                score += 30;
                indicators.Add($"Mass rename detected: {renameCount} files renamed rapidly");
            }
        }

        // 5. Check event rate / density in short period
        if (eventList.Count >= 20)
        {
            var minTime = eventList.Min(e => e.Timestamp);
            var maxTime = eventList.Max(e => e.Timestamp);
            var duration = (maxTime - minTime).TotalSeconds;

            if (duration <= 3.0)
            {
                score += 25;
                indicators.Add($"Abnormal event burst rate: {eventList.Count} events in {duration:F1}s");
            }
        }

        // Cap score at 100
        score = Math.Min(100, score);

        if (_model != null)
        {
            var ordered = eventList.OrderBy(e => e.Timestamp).ToList();
            double[] features = RansomwareFeatures.Compute(ordered, _sample);
            double p = _model.Predict(features);
            int modelScore = (int)Math.Round(p * 100);
            // Rules alone stay below the alert line, except a known ransomware extension.
            int ruleScore = knownExtension ? Math.Clamp(score, 50, 89) : Math.Min(score, 49);
            int final = Math.Max(modelScore, ruleScore);
            var reasons = new List<string>();
            if (p >= 0.5)
            {
                reasons.Add($"AI model: {p:P0} likely ransomware");
                reasons.AddRange(RansomwareFeatures.Describe(features));
            }
            reasons.AddRange(indicators);
            ThreatLevel modelLevel = p >= _model.CriticalThreshold ? ThreatLevel.Critical
                : final >= 50 ? ThreatLevel.High
                : final >= 25 ? ThreatLevel.Medium
                : ThreatLevel.Low;
            return new ThreatAssessment(final, modelLevel, reasons, affectedCount, p);
        }

        ThreatLevel level = score switch
        {
            >= 75 => ThreatLevel.Critical,
            >= 50 => ThreatLevel.High,
            >= 25 => ThreatLevel.Medium,
            _ => ThreatLevel.Low
        };

        return new ThreatAssessment(score, level, indicators, affectedCount);
    }
}
