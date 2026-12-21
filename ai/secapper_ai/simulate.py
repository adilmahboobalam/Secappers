"""Safe, simulated dataset for the ransomware classifier (plan risk: "no real attack data").

Each scenario produces one 10-second window of file-system events, the way Windows'
FileSystemWatcher reports them, plus the first bytes of the files afterwards. Nothing touches the
disk: "encryption" is random bytes. Normal workloads include the hard cases that fool simple rules:
Office saving through temporary files, photo imports, unzipping, compiling, backups of compressed
or encrypted archives, bulk renames and mass deletes by the user.
"""
from __future__ import annotations

import random
import string

from .ransomware_features import Event, Window

WORDS = (
    "the of and to in is report project invoice meeting notes plan budget photo family holiday "
    "lecture assignment chapter draft final summary data results client contract salary tax "
    "receipt scan letter study exam thesis code module test build release design review"
).split()

DOC_TYPES = [".docx", ".xlsx", ".pptx", ".pdf", ".txt", ".csv", ".md", ".odt"]
IMAGE_TYPES = [".jpg", ".jpeg", ".png", ".heic", ".gif"]
CODE_TYPES = [".cs", ".ts", ".js", ".py", ".json", ".xml", ".html", ".css", ".vue", ".java"]
RANSOM_EXTS = [".locked", ".enc", ".crypt", ".akira", ".lockbit", ".phobos", ".djvu", ".payme"]


# ---------------------------------------------------------------- content


def _text(rng: random.Random, n: int) -> bytes:
    out = []
    size = 0
    while size < n:
        w = rng.choice(WORDS)
        out.append(w)
        size += len(w) + 1
    return (" ".join(out)).encode()[:n]


def _code(rng: random.Random, n: int) -> bytes:
    lines = []
    size = 0
    while size < n:
        line = f"    var {rng.choice(WORDS)}{rng.randint(0, 99)} = {rng.choice(WORDS)}({rng.randint(0, 9999)});\n"
        lines.append(line)
        size += len(line)
    return "".join(lines).encode()[:n]


def _random(rng: random.Random, n: int) -> bytes:
    return rng.randbytes(n)


def content_for(ext: str, rng: random.Random, size: int = 4096) -> bytes:
    """Plausible first bytes of a normal file of this type."""
    if ext == ".pdf":
        return b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n" + _text(rng, 600) + b"\nstream\n" + _random(rng, size)
    if ext in (".jpg", ".jpeg"):
        return b"\xff\xd8\xff\xe1" + _random(rng, size)
    if ext == ".png":
        return b"\x89PNG\r\n\x1a\n" + _random(rng, size)
    if ext == ".gif":
        return b"GIF89a" + _random(rng, size)
    if ext in (".heic", ".mp4", ".mov", ".m4a"):
        return b"\x00\x00\x00\x18ftypheic" + _random(rng, size)
    if ext in (".docx", ".xlsx", ".pptx", ".odt", ".zip", ".jar", ".apk", ".nupkg"):
        return b"PK\x03\x04\x14\x00\x06\x00" + _random(rng, size)
    if ext == ".7z":
        return b"7z\xbc\xaf\x27\x1c" + _random(rng, size)
    if ext in (".exe", ".dll"):
        # Executables: header, then code and lots of zero padding (medium entropy).
        body = bytearray(_random(rng, size))
        for i in range(0, len(body), 3):
            body[i] = 0
        return b"MZ\x90\x00" + bytes(body)
    if ext in (".obj", ".pdb", ".o", ".cache", ".bin"):
        body = bytearray(_random(rng, size))
        for i in range(0, len(body), 2):
            body[i] = 0
        return bytes(body)
    if ext in CODE_TYPES:
        return _code(rng, size)
    if ext in (".bak", ".vhdx", ".hc", ".kdbx", ".tib"):
        # Backups and password databases: compressed or encrypted on purpose.
        return _random(rng, size)
    return _text(rng, size)


def encrypted(rng: random.Random, size: int = 4096, mode: str = "full") -> bytes:
    if mode == "intermittent":
        # Encrypts every other 64-byte block, leaving the rest readable (seen in LockFile, BlackCat).
        plain = _text(rng, size)
        out = bytearray(plain)
        for start in range(0, size, 128):
            out[start:start + 64] = rng.randbytes(len(out[start:start + 64]))
        return bytes(out)
    if mode == "marker":
        return b"LOCKED!" + rng.randbytes(8) + rng.randbytes(size)
    return rng.randbytes(size)


# ---------------------------------------------------------------- helpers


def _name(rng: random.Random, ext: str) -> str:
    return f"{rng.choice(WORDS)}_{rng.choice(WORDS)}{rng.randint(1, 999)}{ext}"


def _tree(rng: random.Random, n: int, kinds: list[str]) -> list[str]:
    dirs = ["C:/Users/u/Documents"] + [f"C:/Users/u/Documents/{rng.choice(WORDS)}" for _ in range(rng.randint(0, 6))]
    return [f"{rng.choice(dirs)}/{_name(rng, rng.choice(kinds))}" for _ in range(n)]


class _Rec:
    def __init__(self, rng: random.Random, duration: float):
        self.rng = rng
        self.duration = duration
        self.events: list[Event] = []
        self.files: dict[str, bytes] = {}

    def t(self, i: int, total: int) -> float:
        base = self.duration * i / max(1, total)
        return base + self.rng.random() * 0.05

    def add(self, type_: str, path: str, t: float, old: str | None = None) -> None:
        self.events.append(Event(type_, path, t, old))

    def window(self) -> Window:
        self.events.sort(key=lambda e: e.t)
        return Window(self.events, dict(self.files))


def _ext(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    return name[name.rfind("."):].lower() if "." in name else ""


# ---------------------------------------------------------------- normal workloads


def photo_import(rng):
    r = _Rec(rng, rng.uniform(2, 10))
    n = rng.randint(5, 150)
    for i in range(n):
        p = f"C:/Users/u/Pictures/Import/IMG_{rng.randint(1000, 9999)}{rng.choice(IMAGE_TYPES)}"
        t = r.t(i, n)
        r.add("created", p, t)
        for k in range(rng.randint(1, 3)):
            r.add("changed", p, t + 0.01 * (k + 1))
        r.files[p] = content_for(_ext(p), rng)
    return r.window()


def unzip(rng):
    r = _Rec(rng, rng.uniform(0.5, 6))
    n = rng.randint(10, 300)
    paths = _tree(rng, n, DOC_TYPES + CODE_TYPES + IMAGE_TYPES)
    for i, p in enumerate(paths):
        t = r.t(i, n)
        r.add("created", p, t)
        r.add("changed", p, t + 0.005)
        r.files[p] = content_for(_ext(p), rng)
    return r.window()


def compile_code(rng):
    r = _Rec(rng, rng.uniform(2, 10))
    n = rng.randint(10, 200)
    outs = [f"C:/src/app/obj/Debug/{_name(rng, rng.choice(['.obj', '.dll', '.pdb', '.cache', '.exe', '.json']))}" for _ in range(n)]
    for i, p in enumerate(outs):
        t = r.t(i, n)
        r.add(rng.choice(["created", "changed", "changed"]), p, t)
        r.add("changed", p, t + 0.01)
        r.files[p] = content_for(_ext(p), rng)
        if rng.random() < 0.15:
            r.add("deleted", p.replace(_ext(p), ".tmp"), t + 0.02)
    return r.window()


def git_checkout(rng):
    r = _Rec(rng, rng.uniform(0.5, 5))
    n = rng.randint(5, 250)
    paths = _tree(rng, n, CODE_TYPES)
    for i, p in enumerate(paths):
        kind = rng.choices(["changed", "created", "deleted"], [0.7, 0.2, 0.1])[0]
        r.add(kind, p, r.t(i, n))
        if kind != "deleted":
            r.files[p] = content_for(_ext(p), rng)
    return r.window()


def office_save(rng):
    """Word/Excel save: write ~WRLxxxx.tmp, rename original away, rename the new file in, delete."""
    r = _Rec(rng, rng.uniform(1, 10))
    docs = rng.randint(1, 8)
    for d in range(docs):
        ext = rng.choice([".docx", ".xlsx", ".pptx"])
        p = f"C:/Users/u/Documents/{_name(rng, ext)}"
        base = r.t(d, docs)
        tmp = f"C:/Users/u/Documents/~WRL{rng.randint(1000, 9999)}.tmp"
        tmp2 = f"C:/Users/u/Documents/~WRD{rng.randint(1000, 9999)}.tmp"
        r.add("created", tmp, base)
        r.add("changed", tmp, base + 0.05)
        r.add("renamed", tmp2, base + 0.1, p)
        r.add("renamed", p, base + 0.12, tmp)
        r.add("deleted", tmp2, base + 0.2)
        r.add("created", f"C:/Users/u/Documents/~${p.rsplit('/', 1)[-1][2:]}", base + 0.01)
        r.files[p] = content_for(ext, rng)
    return r.window()


def bulk_rename(rng):
    r = _Rec(rng, rng.uniform(0.5, 4))
    n = rng.randint(10, 200)
    change_ext = rng.random() < 0.3
    for i in range(n):
        old = f"C:/Users/u/Pictures/IMG_{1000 + i}.jpeg"
        new = f"C:/Users/u/Pictures/Holiday {i + 1}{'.jpg' if change_ext else '.jpeg'}"
        r.add("renamed", new, r.t(i, n), old)
        r.files[new] = content_for(".jpg", rng)
    return r.window()


def mass_delete(rng):
    r = _Rec(rng, rng.uniform(0.2, 5))
    n = rng.randint(20, 400)
    for i, p in enumerate(_tree(rng, n, DOC_TYPES + IMAGE_TYPES)):
        r.add("deleted", p, r.t(i, n))
    return r.window()


def backup_write(rng):
    """A backup tool or password manager rewriting a few large high-entropy files."""
    r = _Rec(rng, rng.uniform(3, 10))
    files = [f"D:/Backups/{_name(rng, rng.choice(['.bak', '.7z', '.zip', '.vhdx', '.kdbx', '.tib']))}" for _ in range(rng.randint(1, 3))]
    n = rng.randint(10, 120)
    for i in range(n):
        p = rng.choice(files)
        r.add("changed", p, r.t(i, n))
        r.files[p] = content_for(_ext(p), rng)
    return r.window()


def sync_download(rng):
    r = _Rec(rng, rng.uniform(2, 10))
    n = rng.randint(3, 120)
    paths = _tree(rng, n, DOC_TYPES + IMAGE_TYPES + [".mp4", ".zip"])
    for i, p in enumerate(paths):
        t = r.t(i, n)
        tmp = p + ".partial"
        r.add("created", tmp, t)
        r.add("changed", tmp, t + 0.02)
        r.add("renamed", p, t + 0.04, tmp)
        r.files[p] = content_for(_ext(p), rng)
    return r.window()


def editing(rng):
    """Light everyday use: a few documents saved now and then."""
    r = _Rec(rng, 10)
    n = rng.randint(1, 12)
    paths = _tree(rng, rng.randint(1, 4), DOC_TYPES + CODE_TYPES)
    for i in range(n):
        p = rng.choice(paths)
        r.add("changed", p, r.t(i, n))
        r.files[p] = content_for(_ext(p), rng)
    return r.window()


def archive_create(rng):
    """User zips a folder: one big new archive, the originals untouched or deleted (move to archive)."""
    r = _Rec(rng, rng.uniform(1, 10))
    z = f"C:/Users/u/Documents/{_name(rng, rng.choice(['.zip', '.7z']))}"
    r.add("created", z, 0)
    for i in range(rng.randint(5, 60)):
        r.add("changed", z, 0.1 * (i + 1))
    if rng.random() < 0.5:
        n = rng.randint(5, 80)
        for i, p in enumerate(_tree(rng, n, DOC_TYPES)):
            r.add("deleted", p, r.t(i, n))
    r.files[z] = content_for(_ext(z), rng)
    return r.window()


NORMAL = {
    "photo_import": photo_import,
    "unzip": unzip,
    "compile": compile_code,
    "git_checkout": git_checkout,
    "office_save": office_save,
    "bulk_rename": bulk_rename,
    "mass_delete": mass_delete,
    "backup_write": backup_write,
    "sync_download": sync_download,
    "editing": editing,
    "archive_create": archive_create,
}


# ---------------------------------------------------------------- attacks


def _victims(rng, lo, hi):
    n = rng.randint(lo, hi)
    kinds = DOC_TYPES + IMAGE_TYPES + [".zip", ".mp4"]
    if rng.random() < 0.4:  # one folder at a time
        d = f"C:/Users/u/{rng.choice(['Documents', 'Desktop', 'Pictures'])}/{rng.choice(WORDS)}"
        return [f"{d}/{_name(rng, rng.choice(kinds))}" for _ in range(n)]
    return _tree(rng, n, kinds)


def _writes(r: _Rec, rng, path: str, t: float) -> float:
    """A write as FileSystemWatcher reports it: usually two Changed events, sometimes one or three."""
    k = rng.choices([1, 2, 3], [0.25, 0.55, 0.2])[0]
    for i in range(k):
        r.add("changed", path, t + 0.003 * i)
    return t + 0.003 * k


def _note(r: _Rec, rng, paths, t):
    if rng.random() < 0.6:
        d = paths[0].rsplit("/", 1)[0]
        note = f"{d}/{rng.choice(['README_RESTORE.txt', 'HOW_TO_DECRYPT.txt', '!!!READ_ME!!!.txt', 'restore-files.html'])}"
        r.add("created", note, t)
        r.add("changed", note, t + 0.01)
        r.files[note] = b"Your files are encrypted. To get them back " + _text(rng, 600)


def _mode(rng):
    return rng.choices(["full", "intermittent", "marker"], [0.6, 0.25, 0.15])[0]


def encrypt_in_place(rng, lo=3, hi=200):
    r = _Rec(rng, rng.uniform(1, 10))
    paths = _victims(rng, lo, hi)
    mode = _mode(rng)
    for i, p in enumerate(paths):
        t = r.t(i, len(paths))
        _writes(r, rng, p, t)
        r.files[p] = encrypted(rng, mode=mode)
    _note(r, rng, paths, r.duration)
    return r.window()


def encrypt_and_rename(rng, lo=3, hi=200):
    r = _Rec(rng, rng.uniform(1, 10))
    paths = _victims(rng, lo, hi)
    mode = _mode(rng)
    style = rng.choice(["known", "random_ext", "random_name"])
    ext = rng.choice(RANSOM_EXTS) if style == "known" else "." + "".join(rng.choices(string.ascii_lowercase + string.digits, k=rng.randint(4, 8)))
    rename_first = rng.random() < 0.3
    for i, p in enumerate(paths):
        t = r.t(i, len(paths))
        if style == "random_name":
            new = p.rsplit("/", 1)[0] + "/" + "".join(rng.choices(string.ascii_uppercase + string.digits, k=16)) + ext
        else:
            new = p + ext
        if rename_first:
            r.add("renamed", new, t, p)
            _writes(r, rng, new, t + 0.01)
        else:
            t2 = _writes(r, rng, p, t)
            r.add("renamed", new, t2 + 0.01, p)
        r.files[new] = encrypted(rng, mode=mode)
    _note(r, rng, paths, r.duration)
    return r.window()


def copy_encrypt_delete(rng, lo=3, hi=200):
    r = _Rec(rng, rng.uniform(1, 10))
    paths = _victims(rng, lo, hi)
    ext = rng.choice(RANSOM_EXTS + [".bin", ".dat", ""])
    mode = _mode(rng)
    for i, p in enumerate(paths):
        t = r.t(i, len(paths))
        new = p + ext if ext else p + "." + "".join(rng.choices(string.ascii_lowercase, k=5))
        r.add("created", new, t)
        t2 = _writes(r, rng, new, t + 0.005)
        r.add("deleted", p, t2 + 0.01)
        r.files[new] = encrypted(rng, mode=mode)
    _note(r, rng, paths, r.duration)
    return r.window()


def slow_attack(rng):
    """Throttled ransomware: a handful of files per window to stay under rate rules."""
    return rng.choice([encrypt_in_place, encrypt_and_rename, copy_encrypt_delete])(rng, 1, 6)


ATTACKS = {
    "encrypt_in_place": encrypt_in_place,
    "encrypt_and_rename": encrypt_and_rename,
    "copy_encrypt_delete": copy_encrypt_delete,
    "slow_attack": slow_attack,
}


def dataset(n_normal: int, n_attack: int, seed: int):
    """[(scenario, label, Window)] with normal and attack scenarios evenly mixed."""
    rng = random.Random(seed)
    rows = []
    normal = list(NORMAL.items())
    attacks = list(ATTACKS.items())
    for i in range(n_normal):
        name, fn = normal[i % len(normal)]
        rows.append((name, 0, fn(random.Random(rng.getrandbits(64)))))
    for i in range(n_attack):
        name, fn = attacks[i % len(attacks)]
        rows.append((name, 1, fn(random.Random(rng.getrandbits(64)))))
    rng.shuffle(rows)
    return rows
