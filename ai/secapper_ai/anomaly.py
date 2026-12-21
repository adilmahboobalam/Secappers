"""Unusual behaviour detection (FR-AI-01, FR-AI-02, FR-AI-08).

The API server describes one device's activity in the last hour as numbers only (hour, counts,
bytes, whether the device or country is new). It sends that window together with the user's
earlier windows. Nothing else reaches this service: no names, no contents, no e-mail (FR-AI-07).

With 14 days of history or more, an Isolation Forest trained on the user's own windows scores the
new one; the rules below are always applied too, and the higher score wins. Each score comes with
the reasons that made it high.
"""
from __future__ import annotations

import math
from collections import OrderedDict
from dataclasses import dataclass, field

import numpy as np
from sklearn.ensemble import IsolationForest

MIN_HISTORY_DAYS = 14
MIN_HISTORY_WINDOWS = 30

ALERT = 0.6        # an alert is raised
HIGH = 0.7
PASSPHRASE = 0.8   # the device must enter the vault passphrase again (FR-AI-02)


@dataclass
class ActivityWindow:
    hour: int                 # 0..23, UTC
    weekday: int              # 0 = Monday
    newDevice: bool = False   # device first seen in the last 24 hours
    newCountry: bool = False  # country never seen on this account
    country: str | None = None
    failedUnlocks: int = 0
    downloads: int = 0
    downloadBytes: int = 0
    deletes: int = 0
    uploads: int = 0
    deviceActiveDays: int = 0  # days this device was active before


@dataclass
class Score:
    score: float
    severity: str | None
    reasons: list[str]
    method: str  # "model" or "rules"
    requirePassphrase: bool
    details: dict = field(default_factory=dict)


def vector(w: ActivityWindow) -> list[float]:
    h = 2 * math.pi * w.hour / 24
    d = 2 * math.pi * w.weekday / 7
    return [
        math.sin(h), math.cos(h),
        math.sin(d) * 0.5, math.cos(d) * 0.5,  # weekday matters less than the hour
        float(w.newDevice), float(w.newCountry),
        math.log1p(w.failedUnlocks),
        math.log1p(w.downloads),
        math.log1p(w.downloadBytes / 1_000_000),
        math.log1p(w.deletes),
        math.log1p(w.uploads),
        1.0 / (1.0 + w.deviceActiveDays),
    ]


def severity(score: float) -> str | None:
    if score >= PASSPHRASE:
        return "critical"
    if score >= HIGH:
        return "high"
    if score >= ALERT:
        return "medium"
    return None


def rules(w: ActivityWindow) -> tuple[float, list[str]]:
    """Scores that need no history. Several signals together raise the score."""
    signals: list[tuple[float, str]] = []
    if w.failedUnlocks >= 10:
        signals.append((0.9, f"{w.failedUnlocks} failed unlock attempts in an hour"))
    elif w.failedUnlocks >= 5:
        signals.append((0.75, f"{w.failedUnlocks} failed unlock attempts in an hour"))
    elif w.failedUnlocks >= 3:
        signals.append((0.45, f"{w.failedUnlocks} failed unlock attempts in an hour"))
    if w.deletes >= 100:
        signals.append((0.8, f"{w.deletes} files deleted in an hour"))
    elif w.deletes >= 40:
        signals.append((0.62, f"{w.deletes} files deleted in an hour"))
    mb = w.downloadBytes / 1_000_000
    if w.downloads >= 300 or mb >= 2000:
        signals.append((0.75, f"{w.downloads} files ({mb:,.0f} MB) downloaded in an hour"))
    elif w.downloads >= 100 or mb >= 500:
        signals.append((0.6, f"{w.downloads} files ({mb:,.0f} MB) downloaded in an hour"))
    if w.newCountry:
        signals.append((0.6, f"Country never seen before ({w.country})" if w.country else "Country never seen before"))
    if w.newDevice:
        signals.append((0.3, "Activity from a newly signed-in device"))
    if not signals:
        return 0.0, []
    signals.sort(key=lambda s: -s[0])
    score = min(1.0, signals[0][0] + 0.1 * sum(1 for s, _ in signals[1:] if s >= 0.3))
    return score, [r for _, r in signals]


def _model_reasons(w: ActivityWindow, history: list[ActivityWindow]) -> list[str]:
    reasons = []
    hours = np.array([h.hour for h in history])
    near = np.minimum(np.abs(hours - w.hour), 24 - np.abs(hours - w.hour)) <= 1
    if near.mean() < 0.02:
        reasons.append(f"{w.hour:02d}:00 UTC is outside your usual hours")
    for attr, label in (("downloads", "files downloaded"), ("deletes", "files deleted"), ("uploads", "files uploaded"),
                        ("failedUnlocks", "failed unlock attempts")):
        values = np.array([getattr(h, attr) for h in history])
        cur = getattr(w, attr)
        usual = float(np.percentile(values, 99)) if len(values) else 0.0
        if cur >= 3 and cur > max(2 * usual, usual + 5):
            reasons.append(f"{cur} {label} in an hour (usually up to {usual:.0f})")
    mb_hist = np.array([h.downloadBytes for h in history]) / 1_000_000
    mb = w.downloadBytes / 1_000_000
    if mb >= 50 and mb > 2 * float(np.percentile(mb_hist, 99)):
        reasons.append(f"{mb:,.0f} MB downloaded in an hour (usually up to {float(np.percentile(mb_hist, 99)):,.0f} MB)")
    if w.newDevice:
        reasons.append("Activity from a newly signed-in device")
    if w.newCountry:
        reasons.append(f"Country never seen before ({w.country})" if w.country else "Country never seen before")
    return reasons


class _ModelCache:
    """Per-user forests, rebuilt when the history changes (the API sends a stable user key)."""

    def __init__(self, size: int = 256):
        self.size = size
        self.items: OrderedDict[tuple, IsolationForest] = OrderedDict()

    def get(self, key: tuple, history: np.ndarray) -> IsolationForest:
        model = self.items.get(key)
        if model is None:
            model = IsolationForest(n_estimators=150, max_samples=min(256, len(history)), contamination="auto", random_state=0)
            model.fit(history)
            self.items[key] = model
            if len(self.items) > self.size:
                self.items.popitem(last=False)
        else:
            self.items.move_to_end(key)
        return model


_cache = _ModelCache()


def score(current: ActivityWindow, history: list[ActivityWindow], history_days: int, user_key: str = "") -> Score:
    rule_score, rule_reasons = rules(current)
    enough = history_days >= MIN_HISTORY_DAYS and len(history) >= MIN_HISTORY_WINDOWS
    if not enough:
        s = round(rule_score, 3)
        return Score(s, severity(s), rule_reasons, "rules", s >= PASSPHRASE, {"historyWindows": len(history)})

    H = np.array([vector(h) for h in history])
    model = _cache.get((user_key, len(history), tuple(H[-1])), H)
    # score_samples is minus the Isolation Forest anomaly score: about 0.5 for ordinary points,
    # towards 1 for points that are isolated quickly.
    raw = float(-model.score_samples(np.array([vector(current)]))[0])
    usual = float(np.percentile(-model.score_samples(H), 95))
    # Rescale so that the user's own 95th percentile is 0.5 and a clearly isolated point is near 1.
    model_score = max(0.0, min(1.0, 0.5 + (raw - usual) / max(0.05, 0.75 - usual) * 0.5))
    reasons = _model_reasons(current, history) if model_score >= ALERT else []
    if model_score >= rule_score:
        s, method, why = model_score, "model", reasons or rule_reasons
    else:
        s, method, why = rule_score, "rules", rule_reasons + [r for r in reasons if r not in rule_reasons]
    if s >= ALERT and not why:
        why = ["This hour's activity is unlike your usual pattern"]
    s = round(s, 3)
    return Score(s, severity(s), why, method, s >= PASSPHRASE,
                 {"historyWindows": len(history), "isolationForest": round(raw, 4), "usual95": round(usual, 4)})
