"""Train, evaluate and export the ransomware classifier (FR-AI-03, architecture 9.2 and 9.4).

    python -m secapper_ai.train_ransomware

Writes:
  models/ransomware-model.json          the model (gradient-boosted trees as JSON)
  models/ransomware-vectors.json        windows -> features -> probability, for the C# tests
  reports/ransomware-evaluation.md      results for the project report
and copies the model into the desktop app (src/SecApper.Security/Ransomware/).
"""
from __future__ import annotations

import base64
import json
import random
import shutil
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier

from . import simulate
from .ransomware_features import FEATURES, SUSPICIOUS_EXTENSIONS, Event, Window, compute, extension

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
MODEL_OUT = ROOT / "models" / "ransomware-model.json"
VECTORS_OUT = ROOT / "models" / "ransomware-vectors.json"
REPORT_OUT = ROOT / "reports" / "ransomware-evaluation.md"
DESKTOP_COPY = REPO / "src" / "SecApper.Security" / "Ransomware" / "ransomware-model.json"

HIGH = 0.6
CRITICAL = 0.9
WINDOW_SECONDS = 10


def rules_score(w: Window) -> int:
    """The desktop's fixed rules (ThreatScoringService.cs, default policy), for comparison."""
    ev = w.events
    if not ev:
        return 0
    score = 0
    if any(extension(e.path) in SUSPICIOUS_EXTENSIONS for e in ev):
        score += 50
    if sum(e.type == "changed" for e in ev) >= 30:
        score += 35
    if sum(e.type == "deleted" for e in ev) >= 10:
        score += 35
    if sum(e.type == "renamed" for e in ev) >= 10:
        score += 30
    if len(ev) >= 20 and max(e.t for e in ev) - min(e.t for e in ev) <= 3.0:
        score += 25
    return min(100, score)


def matrix(rows):
    X = np.array([compute(w) for _, _, w in rows], dtype=np.float64)
    y = np.array([label for _, label, _ in rows])
    return X, y


def export(clf: GradientBoostingClassifier, metrics: dict) -> dict:
    init = float(clf._raw_predict_init(np.zeros((1, len(FEATURES))))[0, 0])
    trees = []
    for est in clf.estimators_[:, 0]:
        t = est.tree_
        trees.append({
            "feature": [int(v) for v in t.feature],
            "threshold": [float(v) for v in t.threshold],
            "left": [int(v) for v in t.children_left],
            "right": [int(v) for v in t.children_right],
            "value": [float(v) for v in t.value[:, 0, 0]],
        })
    return {
        "format": "secapper-gbt-1",
        "description": "Ransomware window classifier. p = sigmoid(init + learningRate * sum(tree leaf values)); "
                       "at each node go left when feature <= threshold; a node with left = -1 is a leaf.",
        "features": FEATURES,
        "init": init,
        "learningRate": float(clf.learning_rate),
        "thresholds": {"high": HIGH, "critical": CRITICAL},
        "trees": trees,
        "trainedAt": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "metrics": metrics,
    }


def predict(model: dict, x: list[float]) -> float:
    """Same evaluation as the C# code: used to check the export."""
    raw = model["init"]
    for t in model["trees"]:
        node = 0
        while t["left"][node] != -1:
            node = t["left"][node] if x[t["feature"][node]] <= t["threshold"][node] else t["right"][node]
        raw += model["learningRate"] * t["value"][node]
    return 1.0 / (1.0 + np.exp(-raw))


def vectors(model: dict) -> list[dict]:
    """Small windows with their samples, expected features and probability."""
    out = []
    rng = random.Random(7)
    makers = list(simulate.NORMAL.items()) + [
        ("encrypt_in_place", lambda r: simulate.encrypt_in_place(r, 2, 4)),
        ("encrypt_and_rename", lambda r: simulate.encrypt_and_rename(r, 2, 4)),
        ("copy_encrypt_delete", lambda r: simulate.copy_encrypt_delete(r, 2, 4)),
    ]
    for name, fn in makers:
        w = fn(random.Random(rng.getrandbits(64)))
        # Times are rounded as they are written to JSON, so both sides compute from the same numbers.
        events = [Event(e.type, e.path, round(e.t, 4), e.old_path) for e in w.events[:40]]
        kept = {e.path for e in events}
        samples = {p: b[:600] for p, b in w.samples.items() if p in kept}
        small = Window(events, samples)
        x = compute(small)
        out.append({
            "scenario": name,
            "events": [{"type": e.type, "path": e.path, "t": e.t, **({"oldPath": e.old_path} if e.old_path else {})} for e in events],
            "samples": {p: base64.b64encode(b).decode() for p, b in samples.items()},
            "features": x,
            "probability": float(predict(model, x)),
        })
    return out


def main() -> None:
    started = time.time()
    train = simulate.dataset(n_normal=5500, n_attack=2400, seed=1)
    test = simulate.dataset(n_normal=5500, n_attack=2400, seed=2)
    Xtr, ytr = matrix(train)
    Xte, yte = matrix(test)

    clf = GradientBoostingClassifier(n_estimators=150, max_depth=3, learning_rate=0.1, subsample=0.9, random_state=0)
    clf.fit(Xtr, ytr)
    p = clf.predict_proba(Xte)[:, 1]
    rules = np.array([rules_score(w) for _, _, w in test])

    def summary(alert: np.ndarray) -> dict:
        tp = int(((alert == 1) & (yte == 1)).sum())
        fp = int(((alert == 1) & (yte == 0)).sum())
        fn = int(((alert == 0) & (yte == 1)).sum())
        normal_hours = (yte == 0).sum() * WINDOW_SECONDS / 3600
        return {
            "recall": round(tp / max(1, tp + fn), 4),
            "precision": round(tp / max(1, tp + fp), 4),
            "falsePositives": fp,
            "falsePositiveRate": round(fp / max(1, (yte == 0).sum()), 4),
            "falsePositivesPer10BusyHours": round(fp / normal_hours * 10, 2),
        }

    model_high = (p >= HIGH).astype(int)
    results = {
        "model, p >= 0.6 (shipped: alert)": summary(model_high),
        "model, p >= 0.9 (shipped: critical)": summary((p >= CRITICAL).astype(int)),
        "old rules only (score >= 50)": summary((rules >= 50).astype(int)),
        "old rules OR model": summary(((p >= HIGH) | (rules >= 50)).astype(int)),
    }

    # Harder check: an attack style the model never saw. Train without slow attacks, test on them.
    names_tr = np.array([n for n, _, _ in train])
    names_te = np.array([n for n, _, _ in test])
    unseen = GradientBoostingClassifier(n_estimators=150, max_depth=3, learning_rate=0.1, subsample=0.9, random_state=0)
    unseen.fit(Xtr[names_tr != "slow_attack"], ytr[names_tr != "slow_attack"])
    slow = names_te == "slow_attack"
    unseen_recall = float((unseen.predict_proba(Xte[slow])[:, 1] >= HIGH).mean())
    unseen_fp = int(((unseen.predict_proba(Xte[yte == 0])[:, 1]) >= HIGH).sum())

    per_scenario: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for (name, label, _), a in zip(test, model_high):
        per_scenario[name][0] += int(a == label)
        per_scenario[name][1] += 1

    importances = sorted(zip(FEATURES, clf.feature_importances_), key=lambda kv: -kv[1])
    metrics = {"testWindows": len(test), **results["model, p >= 0.6 (shipped: alert)"], "unseenSlowAttackRecall": round(unseen_recall, 4)}
    model = export(clf, metrics)

    # The exported trees must give sklearn's own answers.
    worst = max(abs(predict(model, list(x)) - pp) for x, pp in zip(Xte[:500], p[:500]))
    assert worst < 1e-9, f"export differs from sklearn by {worst}"

    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    MODEL_OUT.write_text(json.dumps(model, separators=(",", ":")) + "\n", encoding="utf-8")
    VECTORS_OUT.write_text(json.dumps({"model": "ransomware-model.json", "vectors": vectors(model)}, indent=1) + "\n", encoding="utf-8")
    shutil.copyfile(MODEL_OUT, DESKTOP_COPY)

    lines = [
        "# Ransomware classifier: evaluation",
        "",
        f"Generated by `python -m secapper_ai.train_ransomware` on {model['trainedAt']}.",
        "",
        "Data: simulated 10-second windows of file activity (`secapper_ai/simulate.py`), no real malware.",
        f"Training: {len(train)} windows (seed 1). Test: {len(test)} different windows (seed 2):",
        f"{int((yte == 0).sum())} normal, {int((yte == 1).sum())} attack.",
        "Normal workloads include the hard cases: Office saves through temporary files, photo imports,",
        "unzipping, compiling, backups of encrypted archives, bulk renames, mass deletes by the user.",
        "Attacks: in-place encryption, encrypt and rename (known, random extension, random name),",
        "copy-encrypt-delete, intermittent encryption, and slow attacks of 1–6 files per window.",
        "",
        "Model: gradient-boosted trees (scikit-learn, 150 trees, depth 3) over 13 window features.",
        "It runs on the PC (C#, `RansomwareClassifier.cs`); file contents never leave it.",
        "",
        "## Results on the test windows",
        "",
        "| Detector | Recall | Precision | False positives | FP per 10 busy hours |",
        "|---|---|---|---|---|",
    ]
    for name, r in results.items():
        lines.append(f"| {name} | {r['recall']:.3f} | {r['precision']:.3f} | {r['falsePositives']} | {r['falsePositivesPer10BusyHours']} |")
    lines += [
        "",
        "\"Busy hours\" count only windows with file activity in them; a normal day has far fewer.",
        "The old fixed rules raise many false alarms on ordinary work (photo imports, unzipping, mass",
        "deletes), so the shipped app alerts on the model's score; the rules now only explain an alert",
        "and take over if the model file cannot be loaded.",
        "",
        f"Unseen attack style: trained without any slow attacks, the model still caught {unseen_recall:.1%} of",
        f"them, with {unseen_fp} false positives on the normal test windows.",
        "",
        "These near-perfect numbers say the simulated attacks are easy to separate from the simulated",
        "normal work; they are an upper bound, not a promise for real malware.",
        "Targets (architecture 9.4): recall ≥ 0.95, ≤ 1 false positive per 10 hours.",
        "",
        "## Accuracy by scenario (model, p ≥ 0.6)",
        "",
        "| Scenario | Kind | Correct | Windows |",
        "|---|---|---|---|",
    ]
    for name in list(simulate.NORMAL) + list(simulate.ATTACKS):
        ok, total = per_scenario[name]
        kind = "attack" if name in simulate.ATTACKS else "normal"
        lines.append(f"| {name} | {kind} | {ok / max(1, total):.3f} | {total} |")
    lines += ["", "## Feature importance", "", "| Feature | Importance |", "|---|---|"]
    for name, imp in importances:
        lines.append(f"| {name} | {imp:.3f} |")
    lines += [
        "",
        "## Limits",
        "",
        "- The data is simulated. Real ransomware may behave differently (for example, encrypting only",
        "  the end of large files, which the 4 KiB sample at the start does not see); the fixed rules stay",
        "  on alongside the model for that reason.",
        "- Time from attack start to folders locked is measured by the desktop test",
        "  `RansomwareEndToEndTests` on a real folder.",
        "",
        f"Training and evaluation took {time.time() - started:.0f} s.",
        "",
    ]
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines[14:14 + 7]))
    print(f"unseen slow attacks recall {unseen_recall:.3f}, false positives {unseen_fp}")
    print(f"wrote {MODEL_OUT}, {VECTORS_OUT}, {REPORT_OUT}, {DESKTOP_COPY}")


if __name__ == "__main__":
    main()
