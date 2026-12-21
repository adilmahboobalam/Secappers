"""Tests of the AI module: features, exported models and the scoring service.

    .venv/Scripts/python -m pytest -q
"""
from __future__ import annotations

import base64
import json
import random
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from secapper_ai import anomaly, organiser, simulate
from secapper_ai.ransomware_features import Event, Window, compute, entropy, extension, header_matches
from secapper_ai.train_ransomware import predict

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent


# ---------------------------------------------------------------- ransomware features


def test_extension_matches_dotnet_rules():
    assert extension("C:/a/Report.PDF") == ".pdf"
    assert extension("C:\\a\\archive.tar.gz") == ".gz"
    assert extension("C:/a/.gitignore") == ".gitignore"
    assert extension("C:/a/noext") == ""
    assert extension("C:/a/trailing.") == ""
    assert extension("C:/dir.d/file") == ""


def test_entropy_and_headers():
    assert entropy(b"") == 0
    assert entropy(b"aaaa") == 0
    assert entropy(bytes(range(256)) * 4) == pytest.approx(8.0)
    assert header_matches(".pdf", b"%PDF-1.7 hello") is True
    assert header_matches(".pdf", random.Random(1).randbytes(64)) is False
    assert header_matches(".mp4", b"\x00\x00\x00\x18ftypisom") is True
    assert header_matches(".txt", b"anything at all") is None


def test_encrypted_window_scores_high_and_normal_low():
    model = json.loads((ROOT / "models" / "ransomware-model.json").read_text(encoding="utf-8"))
    rng = random.Random(3)
    attack = compute(simulate.encrypt_and_rename(rng, 20, 30))
    normal = compute(simulate.photo_import(rng))
    assert predict(model, attack) >= model["thresholds"]["critical"]
    assert predict(model, normal) < model["thresholds"]["high"]


def test_empty_window_is_all_zero():
    assert compute(Window([])) == [0.0] * 13


def test_vectors_match_features_and_model():
    """The same vectors are checked by the C# tests (RansomwareClassifierTests)."""
    model = json.loads((ROOT / "models" / "ransomware-model.json").read_text(encoding="utf-8"))
    data = json.loads((ROOT / "models" / "ransomware-vectors.json").read_text(encoding="utf-8"))
    assert len(data["vectors"]) >= 10
    for v in data["vectors"]:
        w = Window(
            [Event(e["type"], e["path"], e["t"], e.get("oldPath")) for e in v["events"]],
            {p: base64.b64decode(b) for p, b in v["samples"].items()},
        )
        assert compute(w) == pytest.approx(v["features"], abs=1e-9)
        assert predict(model, v["features"]) == pytest.approx(v["probability"], abs=1e-9)


def test_desktop_has_the_current_model():
    shipped = REPO / "src" / "SecApper.Security" / "Ransomware" / "ransomware-model.json"
    assert shipped.read_bytes() == (ROOT / "models" / "ransomware-model.json").read_bytes()


# ---------------------------------------------------------------- organiser


def test_tokenizer():
    assert organiser.tokenize("IMG_20240512_183015.jpg", 3_000_000) == ["img", "#longnum", "#num", "ext:jpg", "size:medium"]
    assert organiser.tokenize("myCamelCase2023v2.pdf") == ["my", "camel", "case", "#year", "#num", "ext:pdf", "size:unknown"]
    assert organiser.tokenize("readme") == ["readme", "ext:none", "size:unknown"]


def test_organiser_vectors_and_typical_names():
    model = json.loads((REPO / "packages" / "organiser" / "src" / "model.json").read_text(encoding="utf-8"))
    vectors = json.loads((REPO / "packages" / "organiser" / "test" / "vectors.json").read_text(encoding="utf-8"))
    for v in vectors:
        assert organiser.tokenize(v["name"], v["size"]) == v["tokens"]
        cat, probs = organiser.predict_with(model, v["name"], v["size"])
        assert cat == v["category"]
        assert probs == pytest.approx(v["probabilities"], abs=1e-9)
    expect = {
        "IMG_20240512_183015.jpg": "photos", "CNIC front.jpg": "ids", "Invoice_10233.pdf": "finance",
        "CS301 Lecture 5.pptx": "study", "Meeting Minutes 2024-03-01.docx": "work", "setup.exe": "other",
    }
    by_name = {v["name"]: v["category"] for v in vectors}
    for name, cat in expect.items():
        assert by_name[name] == cat, name


# ---------------------------------------------------------------- anomaly


def _history(days=30):
    rng = random.Random(1)
    out = []
    for d in range(days):
        for h in (9, 10, 11, 14, 15, 16, 20):
            if rng.random() < 0.6:
                out.append(anomaly.ActivityWindow(hour=h, weekday=d % 7, downloads=rng.randint(0, 4),
                                                  downloadBytes=rng.randint(0, 8_000_000), uploads=rng.randint(0, 6),
                                                  deletes=rng.randint(0, 2), deviceActiveDays=d))
    return out


def test_rules_without_history():
    s = anomaly.score(anomaly.ActivityWindow(hour=3, weekday=1, failedUnlocks=12), [], 2)
    assert s.method == "rules" and s.severity == "critical" and s.requirePassphrase
    assert "12 failed unlock attempts" in s.reasons[0]
    quiet = anomaly.score(anomaly.ActivityWindow(hour=10, weekday=1, uploads=3), [], 2)
    assert quiet.score == 0 and quiet.severity is None


def test_model_flags_stolen_session_but_not_a_normal_hour():
    hist = _history()
    normal = anomaly.score(anomaly.ActivityWindow(hour=10, weekday=2, downloads=2, downloadBytes=3_000_000,
                                                  uploads=3, deviceActiveDays=30), hist, 30, "u1")
    assert normal.score < anomaly.ALERT, normal
    stolen = anomaly.score(anomaly.ActivityWindow(hour=3, weekday=2, newDevice=True, downloads=250,
                                                  downloadBytes=900_000_000), hist, 30, "u1")
    assert stolen.score >= anomaly.HIGH, stolen
    assert stolen.method in ("model", "rules")
    assert any("outside your usual hours" in r for r in stolen.reasons) or any("downloaded" in r for r in stolen.reasons)


# ---------------------------------------------------------------- service


def test_service_scores_and_checks_the_token(monkeypatch):
    from secapper_ai.app import app

    c = TestClient(app)
    assert c.get("/health").json()["status"] == "ok"
    body = {"userKey": "abc", "current": {"hour": 2, "weekday": 0, "failedUnlocks": 6}, "history": [], "historyDays": 1}
    r = c.post("/v1/anomaly/score", json=body)
    assert r.status_code == 200
    assert r.json()["severity"] == "high" and r.json()["method"] == "rules"

    assert c.post("/v1/anomaly/score", json={**body, "names": ["x"]}).status_code == 422, "no extra fields (FR-AI-07)"

    monkeypatch.setenv("AI_SERVICE_TOKEN", "a-long-shared-secret-123")
    assert c.post("/v1/anomaly/score", json=body).status_code == 401
    ok = c.post("/v1/anomaly/score", json=body, headers={"X-AI-Token": "a-long-shared-secret-123"})
    assert ok.status_code == 200
