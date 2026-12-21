"""Evaluate the unusual-behaviour detector (architecture 9.4: precision >= 0.8 at recall >= 0.7).

    python -m secapper_ai.eval_anomaly

Simulates users with their own habits over 30 days (the history), then scores a further week of
their normal activity mixed with injected unusual sessions. Writes reports/anomaly-evaluation.md.
"""
from __future__ import annotations

import random
import time
from collections import defaultdict
from pathlib import Path

from .anomaly import ALERT, ActivityWindow, rules, score

ROOT = Path(__file__).resolve().parents[1]
REPORT_OUT = ROOT / "reports" / "anomaly-evaluation.md"


class User:
    def __init__(self, rng: random.Random, uid: int):
        self.rng = rng
        self.key = f"user{uid}"
        start = rng.randint(6, 11)
        self.hours = [(start + i) % 24 for i in range(rng.randint(8, 15))]  # usual active hours (UTC)
        self.devices = rng.randint(1, 3)
        self.down_rate = rng.uniform(0.5, 6)
        self.up_rate = rng.uniform(0.5, 8)
        self.mb_per_file = rng.uniform(0.2, 8)
        self.active_prob = rng.uniform(0.25, 0.6)

    def normal_window(self, day: int, device_days: int) -> ActivityWindow:
        r = self.rng
        hour = r.choice(self.hours)
        downloads = _poisson(r, self.down_rate)
        if r.random() < 0.03:  # now and then a bigger download (a folder to a new PC)
            downloads += r.randint(10, 40)
        return ActivityWindow(
            hour=hour,
            weekday=day % 7,
            failedUnlocks=1 if r.random() < 0.04 else 0,
            downloads=downloads,
            downloadBytes=int(downloads * self.mb_per_file * 1_000_000 * r.uniform(0.5, 1.5)),
            deletes=_poisson(r, 1.0) + (r.randint(5, 15) if r.random() < 0.03 else 0),
            uploads=_poisson(r, self.up_rate),
            deviceActiveDays=device_days,
        )

    def history(self, days: int) -> list[ActivityWindow]:
        out = []
        for day in range(days):
            for h in self.hours:
                if self.rng.random() < self.active_prob / 3:
                    w = self.normal_window(day, day)
                    w.hour = h
                    out.append(w)
        return out


def _poisson(r: random.Random, lam: float) -> int:
    # Knuth's method; small lambdas only.
    L, k, p = pow(2.718281828, -lam), 0, 1.0
    while True:
        p *= r.random()
        if p <= L:
            return k
        k += 1


def _odd_hour(u: User, r: random.Random) -> int:
    choices = [h for h in range(24) if all(min(abs(h - x), 24 - abs(h - x)) > 2 for x in u.hours)]
    return r.choice(choices) if choices else r.randint(0, 23)


def injected(u: User, kind: str, day: int) -> ActivityWindow:
    r = u.rng
    if kind == "stolen_session_at_night":
        n = r.randint(30, 400)
        return ActivityWindow(hour=_odd_hour(u, r), weekday=day % 7, newDevice=True, downloads=n,
                              downloadBytes=int(n * u.mb_per_file * 1_000_000), deviceActiveDays=0)
    if kind == "brute_force_unlock":
        return ActivityWindow(hour=r.choice([_odd_hour(u, r), r.choice(u.hours)]), weekday=day % 7,
                              failedUnlocks=r.randint(5, 25), newDevice=r.random() < 0.5, deviceActiveDays=r.choice([0, 30]))
    if kind == "mass_delete":
        return ActivityWindow(hour=r.choice(u.hours), weekday=day % 7, deletes=r.randint(40, 400), deviceActiveDays=30)
    if kind == "bulk_download_known_device":
        n = int(max(60, u.down_rate * r.uniform(20, 60)))
        return ActivityWindow(hour=r.choice(u.hours), weekday=day % 7, downloads=n,
                              downloadBytes=int(n * u.mb_per_file * 1_000_000), deviceActiveDays=30)
    if kind == "foreign_sign_in":
        n = r.randint(5, 60)
        return ActivityWindow(hour=r.randint(0, 23), weekday=day % 7, newDevice=True, newCountry=True, country="XX",
                              downloads=n, downloadBytes=int(n * u.mb_per_file * 1_000_000), deviceActiveDays=0)
    raise ValueError(kind)


KINDS = ["stolen_session_at_night", "brute_force_unlock", "mass_delete", "bulk_download_known_device", "foreign_sign_in"]


def main() -> None:
    started = time.time()
    rng = random.Random(5)
    rows = []  # (kind, label, model_score, rule_score)
    for uid in range(60):
        u = User(random.Random(rng.getrandbits(64)), uid)
        hist = u.history(30)
        for i in range(60):
            w = u.normal_window(30 + i // 9, 30)
            rows.append(("normal", 0, score(w, hist, 30, u.key).score, rules(w)[0]))
        # A new device of the user's own (a new phone) during usual hours: normal, but new.
        w = u.normal_window(33, 0)
        w.newDevice = True
        w.deviceActiveDays = 0
        rows.append(("own_new_device", 0, score(w, hist, 30, u.key).score, rules(w)[0]))
        for kind in KINDS:
            w = injected(u, kind, 34)
            rows.append((kind, 1, score(w, hist, 30, u.key).score, rules(w)[0]))

    def metrics(idx: int):
        tp = sum(1 for r in rows if r[1] == 1 and r[idx] >= ALERT)
        fp = sum(1 for r in rows if r[1] == 0 and r[idx] >= ALERT)
        fn = sum(1 for r in rows if r[1] == 1 and r[idx] < ALERT)
        return tp / max(1, tp + fp), tp / max(1, tp + fn), fp

    mp, mr, mfp = metrics(2)
    rp, rr, rfp = metrics(3)
    by_kind = defaultdict(lambda: [0, 0])
    for kind, label, s, _ in rows:
        by_kind[kind][0] += int((s >= ALERT) == bool(label))
        by_kind[kind][1] += 1
    normal_windows = sum(1 for r in rows if r[1] == 0)

    lines = [
        "# Unusual-behaviour detector: evaluation",
        "",
        "Generated by `python -m secapper_ai.eval_anomaly`.",
        "",
        "Data: 60 simulated users, each with their own active hours, devices and download, upload and",
        "delete rates. 30 days of history per user; then 60 normal hourly windows each, one sign-in from",
        "the user's own new phone, and one of each injected unusual session.",
        "",
        "Detector: Isolation Forest per user over 12 features (hour and weekday as angles, new device,",
        "new country, failed unlocks, downloads, MB downloaded, deletes, uploads, device familiarity),",
        "plus fixed rules; the higher score wins. Alert at a score of 0.6 or more.",
        "",
        "| Detector | Precision | Recall | False alerts |",
        "|---|---|---|---|",
        f"| Isolation Forest + rules (shipped) | {mp:.3f} | {mr:.3f} | {mfp} of {normal_windows} |",
        f"| Rules only (first 14 days) | {rp:.3f} | {rr:.3f} | {rfp} of {normal_windows} |",
        "",
        "Target: precision ≥ 0.8 at recall ≥ 0.7.",
        "",
        "## By scenario (share handled correctly)",
        "",
        "| Scenario | Unusual? | Correct | Windows |",
        "|---|---|---|---|",
    ]
    for kind in ["normal", "own_new_device"] + KINDS:
        ok, total = by_kind[kind]
        lines.append(f"| {kind} | {'yes' if kind in KINDS else 'no'} | {ok / max(1, total):.3f} | {total} |")
    lines += [
        "",
        "## Limits",
        "",
        "- Simulated users. Real users are less regular; the score is rescaled against each user's own",
        "  95th percentile so that a naturally irregular user does not get constant alerts.",
        "- Hours are UTC on the server; a user who travels across time zones looks unusual at first.",
        "  Answering an alert with \"This was me\" keeps that window in the history the model learns from.",
        "",
        f"Evaluation took {time.time() - started:.0f} s.",
        "",
    ]
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines[11:15]))
    for kind in ["normal", "own_new_device"] + KINDS:
        ok, total = by_kind[kind]
        print(f"  {kind}: {ok}/{total}")


if __name__ == "__main__":
    main()
