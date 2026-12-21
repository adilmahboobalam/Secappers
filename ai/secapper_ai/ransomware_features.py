"""Features of one window of file activity in a protected folder (FR-AI-03).

This is the reference implementation. The desktop app computes the same features in C#
(src/SecApper.Security/Ransomware/RansomwareFeatures.cs); tests/vectors keep the two in step.

A window is the file-system events of one folder over the last 10 seconds, plus the first bytes
(up to 4 KiB) of up to 20 of the files that were written or renamed in it. File contents never
leave the PC: the model runs there.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

SAMPLE_BYTES = 4096
MAX_SAMPLES = 20
# Entropy of a short sample cannot reach the "encrypted" range, so short samples are ignored.
MIN_ENTROPY_SAMPLE = 256
HIGH_ENTROPY = 7.2  # bits per byte

FEATURES = [
    "log_events",
    "created_ratio",
    "changed_ratio",
    "deleted_ratio",
    "renamed_ratio",
    "log_distinct_files",
    "log_distinct_dirs",
    "events_per_second",
    "ext_change_ratio",
    "suspicious_ext_ratio",
    "high_entropy_ratio",
    "mean_entropy",
    "header_mismatch_ratio",
]

# Extensions used by known ransomware families (kept in step with ThreatScoringService.cs).
SUSPICIOUS_EXTENSIONS = {
    ".locked", ".crypto", ".crypted", ".enc", ".crypt", ".wncry", ".stop", ".djvu",
    ".lockbit", ".blackcat", ".makop", ".phobos", ".mallox", ".medusa", ".akira",
    ".ransom", ".payme", ".vault", ".thor", ".locky", ".cerber", ".zepto",
}

# Formats that are compressed or encrypted by design: high entropy is normal for them.
COMPRESSED_EXTENSIONS = {
    ".zip", ".7z", ".rar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".cab", ".jar", ".apk", ".msi",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".heif", ".avif",
    ".mp3", ".m4a", ".aac", ".ogg", ".opus", ".flac", ".mp4", ".m4v", ".mov", ".avi", ".mkv", ".webm",
    ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub",
    ".woff", ".woff2", ".pack", ".nupkg", ".vsix", ".whl",
}

# Leading bytes ("magic numbers") that files of these types always start with.
SIGNATURES: dict[str, list[bytes]] = {
    ".pdf": [b"%PDF"],
    ".png": [b"\x89PNG"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
    ".gif": [b"GIF8"],
    ".bmp": [b"BM"],
    ".webp": [b"RIFF"],
    ".zip": [b"PK"],
    ".docx": [b"PK"],
    ".xlsx": [b"PK"],
    ".pptx": [b"PK"],
    ".odt": [b"PK"],
    ".jar": [b"PK"],
    ".apk": [b"PK"],
    ".epub": [b"PK"],
    ".7z": [b"7z\xbc\xaf"],
    ".rar": [b"Rar!"],
    ".gz": [b"\x1f\x8b"],
    ".exe": [b"MZ"],
    ".dll": [b"MZ"],
    ".mp4": [],  # "ftyp" at offset 4: checked below
    ".mov": [],
    ".m4a": [],
    ".heic": [],
}
_FTYP = {".mp4", ".mov", ".m4a", ".heic"}

CREATED, CHANGED, DELETED, RENAMED = "created", "changed", "deleted", "renamed"


@dataclass
class Event:
    type: str  # created | changed | deleted | renamed
    path: str
    t: float  # seconds
    old_path: str | None = None


@dataclass
class Window:
    events: list[Event]
    # File path (as in the events) -> first bytes of the file now, for the sampled files.
    samples: dict[str, bytes] = field(default_factory=dict)


def extension(path: str) -> str:
    """Lower-case extension with the dot, '' if none (same rule as .NET Path.GetExtension)."""
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    dot = name.rfind(".")
    if dot < 0 or dot == len(name) - 1:
        return ""
    return name[dot:].lower()


def parent_dir(path: str) -> str:
    p = path.replace("\\", "/")
    return p.rsplit("/", 1)[0].lower() if "/" in p else ""


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0..8)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return h


def header_matches(ext: str, data: bytes) -> bool | None:
    """True/False when the type has a known signature, None when it has none (or too few bytes)."""
    if ext not in SIGNATURES or len(data) < 8:
        return None
    if ext in _FTYP:
        return data[4:8] == b"ftyp"
    return any(data.startswith(sig) for sig in SIGNATURES[ext])


def sample_paths(events: list[Event]) -> list[str]:
    """Which files the monitor reads: the most recently written or renamed, up to MAX_SAMPLES."""
    chosen: list[str] = []
    seen: set[str] = set()
    for e in reversed(events):
        if e.type == DELETED:
            continue
        key = e.path.lower()
        if key in seen:
            continue
        seen.add(key)
        chosen.append(e.path)
        if len(chosen) == MAX_SAMPLES:
            break
    return chosen


def compute(window: Window) -> list[float]:
    ev = window.events
    n = len(ev)
    if n == 0:
        return [0.0] * len(FEATURES)

    by_type = {CREATED: 0, CHANGED: 0, DELETED: 0, RENAMED: 0}
    for e in ev:
        by_type[e.type] += 1

    files = {e.path.lower() for e in ev}
    dirs = {parent_dir(e.path) for e in ev}
    span = max(e.t for e in ev) - min(e.t for e in ev)

    renames = [e for e in ev if e.type == RENAMED]
    ext_changes = sum(1 for e in renames if e.old_path is not None and extension(e.old_path) != extension(e.path))

    suspicious = sum(1 for f in files if extension(f) in SUSPICIOUS_EXTENSIONS)

    entropies: list[float] = []
    high = 0
    eligible_entropy = 0
    mismatched = 0
    eligible_header = 0
    for path in sample_paths(ev):
        data = window.samples.get(path)
        if data is None:
            continue
        data = data[:SAMPLE_BYTES]
        ext = extension(path)
        if len(data) >= MIN_ENTROPY_SAMPLE:
            h = entropy(data)
            entropies.append(h)
            if ext not in COMPRESSED_EXTENSIONS:
                eligible_entropy += 1
                if h >= HIGH_ENTROPY:
                    high += 1
        match = header_matches(ext, data)
        if match is not None:
            eligible_header += 1
            if not match:
                mismatched += 1

    return [
        math.log1p(n),
        by_type[CREATED] / n,
        by_type[CHANGED] / n,
        by_type[DELETED] / n,
        by_type[RENAMED] / n,
        math.log1p(len(files)),
        math.log1p(len(dirs)),
        n / max(1.0, span),
        ext_changes / len(renames) if renames else 0.0,
        suspicious / len(files),
        high / eligible_entropy if eligible_entropy else 0.0,
        (sum(entropies) / len(entropies)) / 8.0 if entropies else 0.0,
        mismatched / eligible_header if eligible_header else 0.0,
    ]


def describe(features: list[float]) -> list[str]:
    """Plain-language reasons for the signals that stand out (FR-AI-08)."""
    f = dict(zip(FEATURES, features))
    reasons = []
    if f["high_entropy_ratio"] >= 0.5:
        reasons.append(f"{f['high_entropy_ratio']:.0%} of the changed files now look encrypted (random content)")
    if f["header_mismatch_ratio"] >= 0.3:
        reasons.append(f"{f['header_mismatch_ratio']:.0%} of files no longer match their type (e.g. a .pdf that is not a PDF)")
    if f["ext_change_ratio"] >= 0.5:
        reasons.append(f"{f['ext_change_ratio']:.0%} of renames changed the file extension")
    if f["suspicious_ext_ratio"] > 0:
        reasons.append("Files have extensions used by ransomware")
    if f["events_per_second"] >= 10:
        reasons.append(f"{f['events_per_second']:.0f} file events per second")
    return reasons
