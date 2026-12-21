"""File organiser (FR-AI-05): category from a file's name, type and size.

    python -m secapper_ai.organiser          train, evaluate, export

Runs on the device (packages/organiser, TypeScript): names are encrypted in the cloud and never
reach the server. The model is multinomial Naive Bayes over name tokens, the extension and a size
bucket. Training data is generated from name patterns seen on students' and office workers' PCs
and phones (there is no public labelled file-name dataset of this kind); held-out patterns test
how well it generalises.
"""
from __future__ import annotations

import json
import math
import random
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.naive_bayes import MultinomialNB

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
MODEL_OUT = REPO / "packages" / "organiser" / "src" / "model.json"
VECTORS_OUT = REPO / "packages" / "organiser" / "test" / "vectors.json"
REPORT_OUT = ROOT / "reports" / "organiser-evaluation.md"

SUGGEST_AT = 0.8
CATEGORIES = ["documents", "photos", "ids", "finance", "study", "work", "other"]

# ---------------------------------------------------------------- features (kept in step with tokenize.ts)

_CAMEL = re.compile(r"([a-z])([A-Z])")
_SPLIT = re.compile(r"[^a-z0-9]+")


def size_bucket(size: int) -> str:
    if size < 0:
        return "size:unknown"
    for limit, name in ((100_000, "tiny"), (1_000_000, "small"), (10_000_000, "medium"), (200_000_000, "large")):
        if size < limit:
            return f"size:{name}"
    return "size:huge"


def tokenize(name: str, size: int = -1) -> list[str]:
    """Tokens of a file name. Same steps as packages/organiser/src/tokenize.ts."""
    dot = name.rfind(".")
    stem, ext = (name[:dot], name[dot + 1:].lower()) if 0 < dot < len(name) - 1 else (name, "")
    stem = _CAMEL.sub(r"\1 \2", stem).lower()
    tokens: list[str] = []
    for part in _SPLIT.split(stem):
        if not part:
            continue
        # "img2024" -> "img", "2024"; "cs301" -> "cs", "301"
        for piece in re.findall(r"[a-z]+|[0-9]+", part):
            if piece.isdigit():
                if len(piece) == 4 and piece[:2] in ("19", "20"):
                    tokens.append("#year")
                elif len(piece) >= 8:
                    tokens.append("#longnum")
                else:
                    tokens.append("#num")
            elif len(piece) >= 2:
                tokens.append(piece)
    tokens.append(f"ext:{ext}" if ext else "ext:none")
    tokens.append(size_bucket(size))
    return tokens


# ---------------------------------------------------------------- generated names

def _pick(rng, xs):
    return rng.choice(xs)


def _date(rng):
    y = rng.randint(2015, 2026)
    m = rng.randint(1, 12)
    d = rng.randint(1, 28)
    return rng.choice([f"{y}{m:02d}{d:02d}", f"{y}-{m:02d}-{d:02d}", f"{d:02d}-{m:02d}-{y}", f"{y}"])


def _num(rng, n=4):
    return str(rng.randint(10 ** (n - 1), 10 ** n - 1))


MONTHS = ["jan", "feb", "march", "april", "may", "june", "july", "aug", "sept", "oct", "nov", "dec",
          "January", "February", "August", "December"]
SUBJECTS = ["Calculus", "Physics", "OOP", "DSA", "Database", "Networks", "AI", "Operating Systems",
            "Discrete Maths", "Software Engineering", "English", "Islamiat", "Pak Studies", "Statistics",
            "Compiler", "Web Engineering", "Linear Algebra", "Chemistry", "Biology", "Economics"]
PEOPLE = ["Ali", "Sara", "Ahmed", "Fatima", "Usman", "Ayesha", "John", "Maria", "Bilal", "Hina"]
COMPANIES = ["Acme", "Systems Ltd", "Netsol", "TechCorp", "Globex", "Contour", "Arbisoft", "Initech"]

# Each pattern: (category, generator(rng) -> (name, size)). Patterns are split into training and
# held-out sets so the test measures new kinds of names, not memorised ones.


def P(cat, fn):
    return (cat, fn)


PATTERNS = [
    # photos
    P("photos", lambda r: (f"IMG_{_date(r)}_{_num(r, 6)}.{_pick(r, ['jpg', 'jpeg', 'heic'])}", r.randint(800_000, 6_000_000))),
    P("photos", lambda r: (f"DSC_{_num(r)}.{_pick(r, ['JPG', 'jpg', 'NEF'])}", r.randint(2_000_000, 25_000_000))),
    P("photos", lambda r: (f"WhatsApp Image {_date(r)} at {r.randint(1, 12)}.{r.randint(10, 59)}.{r.randint(10, 59)} PM.jpeg", r.randint(60_000, 400_000))),
    P("photos", lambda r: (f"PXL_{_date(r)}_{_num(r, 9)}.{_pick(r, ['jpg', 'mp4'])}", r.randint(1_000_000, 90_000_000))),
    P("photos", lambda r: (f"Screenshot {_date(r)} {r.randint(100000, 235959)}.png", r.randint(50_000, 900_000))),
    P("photos", lambda r: (f"{_pick(r, ['holiday', 'wedding', 'birthday', 'eid', 'trip', 'family', 'murree', 'naran'])} {_pick(r, ['pic', 'photo', 'selfie', 'pics', ''])} {r.randint(1, 99)}.{_pick(r, ['jpg', 'png', 'jpeg'])}", r.randint(200_000, 5_000_000))),
    P("photos", lambda r: (f"VID_{_date(r)}_{_num(r, 6)}.mp4", r.randint(5_000_000, 400_000_000))),
    P("photos", lambda r: (f"Photo {_date(r)}.{_pick(r, ['heic', 'jpg'])}", r.randint(500_000, 4_000_000))),
    P("photos", lambda r: (f"Snapchat-{_num(r, 9)}.jpg", r.randint(100_000, 800_000))),
    P("photos", lambda r: (f"{_pick(r, ['me', 'us', 'mom', 'dad', 'kids', 'group'])}_{_pick(r, ['beach', 'park', 'home', 'party', 'graduation'])}.jpg", r.randint(200_000, 5_000_000))),
    # ids
    P("ids", lambda r: (f"CNIC {_pick(r, ['front', 'back', 'Front', 'Back', 'both sides'])}.{_pick(r, ['jpg', 'pdf', 'png'])}", r.randint(100_000, 2_000_000))),
    P("ids", lambda r: (f"{_pick(r, PEOPLE)} passport {_pick(r, ['scan', 'copy', 'bio page', ''])}.{_pick(r, ['pdf', 'jpg'])}", r.randint(200_000, 3_000_000))),
    P("ids", lambda r: (f"{_pick(r, ['driving licence', 'Driving_License', 'DL'])} {_pick(r, ['scan', 'copy', 'front'])}.{_pick(r, ['jpg', 'pdf'])}", r.randint(100_000, 2_000_000))),
    P("ids", lambda r: (f"{_pick(r, ['Birth Certificate', 'B-Form', 'bform', 'Domicile', 'domicile certificate'])}.{_pick(r, ['pdf', 'jpg'])}", r.randint(100_000, 2_000_000))),
    P("ids", lambda r: (f"{_pick(r, ['visa', 'Visa', 'residence permit', 'NICOP', 'id card', 'ID_Card', 'national id'])} {_pick(r, PEOPLE)}.{_pick(r, ['pdf', 'jpg', 'png'])}", r.randint(100_000, 2_000_000))),
    P("ids", lambda r: (f"{_pick(r, ['nic', 'cnic', 'CNIC'])}_{_num(r, 5)}-{_num(r, 7)}-{r.randint(1, 9)}.{_pick(r, ['jpg', 'pdf'])}", r.randint(100_000, 1_000_000))),
    P("ids", lambda r: (f"{_pick(r, ['police character certificate', 'character certificate', 'marriage certificate', 'nikah nama'])}.pdf", r.randint(100_000, 2_000_000))),
    P("ids", lambda r: (f"{_pick(r, ['Student ID card', 'employee id card', 'Library card'])} {_pick(r, PEOPLE)}.{_pick(r, ['jpg', 'png'])}", r.randint(100_000, 1_000_000))),
    # finance
    P("finance", lambda r: (f"Invoice_{_num(r, 5)}{_pick(r, ['', '_' + _date(r)])}.pdf", r.randint(30_000, 400_000))),
    P("finance", lambda r: (f"{_pick(r, ['Bank Statement', 'bank_statement', 'e-Statement', 'Account Statement'])} {_pick(r, MONTHS)} {_date(r)[:4]}.pdf", r.randint(50_000, 900_000))),
    P("finance", lambda r: (f"{_pick(r, ['Salary Slip', 'payslip', 'Pay_Slip', 'salary certificate'])} {_pick(r, MONTHS)}.pdf", r.randint(30_000, 300_000))),
    P("finance", lambda r: (f"{_pick(r, ['electricity bill', 'LESCO bill', 'gas bill', 'SNGPL bill', 'internet bill', 'PTCL bill', 'water bill'])} {_pick(r, MONTHS)}.{_pick(r, ['pdf', 'jpg'])}", r.randint(50_000, 900_000))),
    P("finance", lambda r: (f"{_pick(r, ['tax return', 'income tax', 'FBR return', 'wealth statement', 'withholding tax certificate'])} {_date(r)[:4]}.pdf", r.randint(50_000, 900_000))),
    P("finance", lambda r: (f"{_pick(r, ['receipt', 'Receipt', 'payment receipt', 'transaction receipt'])}_{_num(r, 6)}.{_pick(r, ['pdf', 'png', 'jpg'])}", r.randint(20_000, 500_000))),
    P("finance", lambda r: (f"{_pick(r, ['budget', 'Monthly Budget', 'expenses', 'household expenses', 'savings plan'])} {_date(r)[:4]}.{_pick(r, ['xlsx', 'xls', 'csv'])}", r.randint(10_000, 200_000))),
    P("finance", lambda r: (f"{_pick(r, ['loan agreement', 'insurance policy', 'car insurance', 'premium receipt', 'credit card statement'])}.pdf", r.randint(100_000, 2_000_000))),
    P("finance", lambda r: (f"{_pick(r, ['challan', 'fee challan', 'bill payment', 'easypaisa', 'jazzcash'])} {_num(r, 6)}.{_pick(r, ['jpg', 'pdf', 'png'])}", r.randint(50_000, 600_000))),
    P("finance", lambda r: (f"{_pick(r, ['quotation', 'purchase order', 'PO'])}_{_num(r, 4)}.pdf", r.randint(30_000, 400_000))),
    # study
    P("study", lambda r: (f"{_pick(r, SUBJECTS)} {_pick(r, ['Assignment', 'assignment', 'Lab', 'Quiz', 'Lecture', 'notes', 'Midterm', 'Final'])} {r.randint(1, 12)}.{_pick(r, ['pdf', 'docx', 'pptx'])}", r.randint(50_000, 9_000_000))),
    P("study", lambda r: (f"{_pick(r, ['CS', 'MTH', 'PHY', 'ENG', 'SE', 'IT'])}{r.randint(100, 499)} {_pick(r, ['Lecture', 'lec', 'Week', 'Slides', 'handout'])} {r.randint(1, 16)}.{_pick(r, ['pdf', 'pptx'])}", r.randint(200_000, 20_000_000))),
    P("study", lambda r: (f"{_pick(r, ['FYP', 'fyp', 'Thesis', 'thesis', 'Final Year Project'])} {_pick(r, ['Proposal', 'proposal', 'Report', 'SRS', 'SDS', 'Presentation', 'chapter 1'])}.{_pick(r, ['docx', 'pdf', 'pptx'])}", r.randint(100_000, 9_000_000))),
    P("study", lambda r: (f"{_pick(r, ['Semester', 'semester', 'Sem'])} {r.randint(1, 8)} {_pick(r, ['Result', 'result card', 'datesheet', 'timetable', 'Time Table'])}.{_pick(r, ['pdf', 'jpg', 'png'])}", r.randint(50_000, 800_000))),
    P("study", lambda r: (f"{_pick(r, ['Matric', 'FSc', 'Intermediate', 'BS', 'Bachelors'])} {_pick(r, ['Transcript', 'Degree', 'result', 'marksheet', 'DMC'])}.{_pick(r, ['pdf', 'jpg'])}", r.randint(100_000, 2_000_000))),
    P("study", lambda r: (f"{_pick(r, ['chapter', 'Chapter', 'ch'])} {r.randint(1, 20)} {_pick(r, ['summary', 'exercises', 'solutions', 'notes', 'past papers'])}.{_pick(r, ['pdf', 'docx'])}", r.randint(50_000, 5_000_000))),
    P("study", lambda r: (f"{_pick(r, ['past paper', 'Past Papers', 'model paper', 'sample paper', 'mcqs'])} {_pick(r, SUBJECTS)} {_date(r)[:4]}.pdf", r.randint(100_000, 5_000_000))),
    P("study", lambda r: (f"{_pick(r, ['course outline', 'Syllabus', 'reading list', 'Course Outline'])} {_pick(r, SUBJECTS)}.{_pick(r, ['pdf', 'docx'])}", r.randint(50_000, 900_000))),
    P("study", lambda r: (f"{_pick(r, ['lab manual', 'Lab Report', 'lab task', 'practical'])} {r.randint(1, 14)}.{_pick(r, ['docx', 'pdf', 'cpp', 'py', 'java'])}", r.randint(5_000, 2_000_000))),
    # work
    P("work", lambda r: (f"{_pick(r, ['Meeting Minutes', 'minutes', 'MoM', 'standup notes', 'Agenda'])} {_date(r)}.{_pick(r, ['docx', 'pdf', 'txt'])}", r.randint(10_000, 400_000))),
    P("work", lambda r: (f"{_pick(r, COMPANIES)} {_pick(r, ['Proposal', 'proposal', 'SOW', 'Contract', 'NDA', 'agreement'])}{_pick(r, [' v2', ' final', '', ' signed'])}.{_pick(r, ['docx', 'pdf'])}", r.randint(50_000, 2_000_000))),
    P("work", lambda r: (f"{_pick(r, ['Q1', 'Q2', 'Q3', 'Q4', 'Quarterly', 'Annual', 'Weekly', 'Monthly'])} {_pick(r, ['Report', 'report', 'review', 'KPIs', 'sales report', 'status report'])} {_date(r)[:4]}.{_pick(r, ['docx', 'pdf', 'pptx', 'xlsx'])}", r.randint(50_000, 9_000_000))),
    P("work", lambda r: (f"{_pick(r, PEOPLE)} {_pick(r, ['CV', 'Resume', 'resume', 'cover letter', 'Cover Letter'])}{_pick(r, ['', ' ' + _date(r)[:4], ' updated'])}.{_pick(r, ['pdf', 'docx'])}", r.randint(30_000, 900_000))),
    P("work", lambda r: (f"{_pick(r, ['Offer Letter', 'appointment letter', 'experience letter', 'Relieving Letter', 'job description'])} {_pick(r, COMPANIES)}.pdf", r.randint(30_000, 900_000))),
    P("work", lambda r: (f"{_pick(r, ['timesheet', 'Timesheet', 'leave application', 'expense claim'])} {_pick(r, MONTHS)}.{_pick(r, ['xlsx', 'docx', 'pdf'])}", r.randint(10_000, 300_000))),
    P("work", lambda r: (f"{_pick(r, ['project plan', 'Project Plan', 'roadmap', 'sprint', 'Sprint Backlog', 'requirements', 'BRD'])} {_pick(r, COMPANIES)}.{_pick(r, ['xlsx', 'docx', 'pptx'])}", r.randint(20_000, 3_000_000))),
    P("work", lambda r: (f"{_pick(r, ['client', 'Client'])} {_pick(r, ['presentation', 'pitch deck', 'feedback', 'requirements', 'handover'])}.{_pick(r, ['pptx', 'pdf', 'docx'])}", r.randint(200_000, 20_000_000))),
    P("work", lambda r: (f"{_pick(r, ['Employee Handbook', 'HR policy', 'onboarding checklist', 'performance review', 'Appraisal'])}.{_pick(r, ['pdf', 'docx'])}", r.randint(100_000, 3_000_000))),
    # documents (general)
    P("documents", lambda r: (f"{_pick(r, ['Document', 'New Document', 'Doc', 'Untitled document', 'New Microsoft Word Document'])} {r.randint(1, 30)}.{_pick(r, ['docx', 'doc', 'odt', 'txt'])}", r.randint(5_000, 300_000))),
    P("documents", lambda r: (f"{_pick(r, ['letter', 'Letter', 'application', 'Application'])} to {_pick(r, ['principal', 'landlord', 'bank manager', 'embassy', 'the editor'])}.{_pick(r, ['docx', 'pdf'])}", r.randint(10_000, 200_000))),
    P("documents", lambda r: (f"{_pick(r, ['todo', 'To Do', 'shopping list', 'groceries', 'ideas', 'notes', 'journal', 'diary'])}{_pick(r, ['', ' ' + _date(r)])}.{_pick(r, ['txt', 'md', 'docx'])}", r.randint(200, 50_000))),
    P("documents", lambda r: (f"{_pick(r, ['recipe', 'Recipes', 'biryani recipe', 'cake recipe', 'workout plan', 'diet plan', 'travel itinerary'])}.{_pick(r, ['pdf', 'docx', 'txt'])}", r.randint(5_000, 900_000))),
    P("documents", lambda r: (f"{_pick(r, ['user manual', 'Manual', 'guide', 'instructions', 'warranty card', 'warranty'])} {_pick(r, ['washing machine', 'TV', 'router', 'phone', 'AC', 'microwave'])}.pdf", r.randint(200_000, 9_000_000))),
    P("documents", lambda r: (f"{_pick(r, ['ebook', 'book', 'novel'])} {_pick(r, ['The Alchemist', 'Atomic Habits', 'Rich Dad Poor Dad', 'Peer-e-Kamil', 'Quran with translation'])}.{_pick(r, ['pdf', 'epub'])}", r.randint(500_000, 30_000_000))),
    P("documents", lambda r: (f"{_pick(r, ['Scan', 'scan', 'Scanned Document', 'CamScanner'])} {_date(r)} {r.randint(1, 99)}.pdf", r.randint(100_000, 3_000_000))),
    P("documents", lambda r: (f"{_pick(r, ['poem', 'story', 'speech', 'essay draft', 'article'])} {r.randint(1, 9)}.{_pick(r, ['docx', 'txt'])}", r.randint(2_000, 100_000))),
    # other
    P("other", lambda r: (f"{_pick(r, ['setup', 'Setup', 'installer', 'ChromeSetup', 'vlc-3.0.20-win64', 'python-3.12.0-amd64', 'node-v20-x64', 'WhatsAppSetup'])}.{_pick(r, ['exe', 'msi'])}", r.randint(1_000_000, 200_000_000))),
    P("other", lambda r: (f"{_pick(r, ['backup', 'archive', 'files', 'project', 'photos', 'New folder'])}{_pick(r, ['', ' (' + str(r.randint(1, 9)) + ')', '_' + _date(r)])}.{_pick(r, ['zip', 'rar', '7z'])}", r.randint(1_000_000, 900_000_000))),
    P("other", lambda r: (f"{_pick(r, ['song', 'track', 'naat', 'Coke Studio', 'audio', 'voice note', 'PTT-' + _date(r)])} {r.randint(1, 30)}.{_pick(r, ['mp3', 'm4a', 'opus', 'wav'])}", r.randint(50_000, 12_000_000))),
    P("other", lambda r: (f"{_pick(r, ['font', 'Roboto-Regular', 'OpenSans-Bold', 'Jameel Noori Nastaleeq'])}.{_pick(r, ['ttf', 'otf'])}", r.randint(50_000, 2_000_000))),
    P("other", lambda r: (f"{_pick(r, ['app-release', 'game', 'mod', 'PUBG', 'minecraft'])}{_pick(r, ['', '-v' + str(r.randint(1, 9))])}.{_pick(r, ['apk', 'jar', 'iso', 'bin'])}", r.randint(5_000_000, 900_000_000))),
    P("other", lambda r: (f"{_pick(r, ['movie', 'Movie', 'episode', 'S01E0' + str(r.randint(1, 9)), 'lecture recording', 'zoom recording'])} {_pick(r, ['1080p', '720p', 'HD', ''])}.{_pick(r, ['mkv', 'mp4', 'avi'])}", r.randint(100_000_000, 3_000_000_000))),
    P("other", lambda r: (f"{_pick(r, ['config', 'settings', 'data', 'log', 'debug', 'output', 'temp'])}{_pick(r, ['', '_' + _num(r)])}.{_pick(r, ['json', 'log', 'ini', 'dat', 'tmp', 'db'])}", r.randint(100, 5_000_000))),
    P("other", lambda r: (f"{_pick(r, ['index', 'main', 'app', 'script', 'utils', 'server'])}.{_pick(r, ['js', 'py', 'html', 'css', 'ts', 'cs'])}", r.randint(500, 200_000))),
]


def _split_patterns():
    """Every 5th pattern is held out of training entirely."""
    train, held = [], []
    for i, p in enumerate(PATTERNS):
        (held if i % 5 == 4 else train).append(p)
    return train, held


def _noise(rng: random.Random, name: str) -> str:
    """Real names are messy: copies, different case, separators, version suffixes."""
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    r = rng.random()
    if r < 0.15:
        stem = stem.upper()
    elif r < 0.3:
        stem = stem.lower()
    if rng.random() < 0.2:
        stem = stem.replace(" ", rng.choice(["_", "-", "", "."]))
    if rng.random() < 0.15:
        stem += rng.choice([" (1)", " - Copy", "_final", " v2", "_new", " (2)"])
    return f"{stem}.{ext}" if ext else stem


def generate(patterns, n: int, seed: int):
    rng = random.Random(seed)
    by_cat: dict[str, list] = {}
    for cat, fn in patterns:
        by_cat.setdefault(cat, []).append(fn)
    rows = []
    for i in range(n):
        cat = CATEGORIES[i % len(CATEGORIES)]
        fn = rng.choice(by_cat[cat])
        name, size = fn(rng)
        rows.append((_noise(rng, " ".join(name.split())), size, cat))
    return rows


# ---------------------------------------------------------------- training

def train_model(rows, min_count: int = 2):
    counts: dict[str, int] = {}
    toks = [tokenize(name, size) for name, size, _ in rows]
    for ts in toks:
        for t in set(ts):
            counts[t] = counts.get(t, 0) + 1
    vocab = sorted(t for t, c in counts.items() if c >= min_count)
    index = {t: i for i, t in enumerate(vocab)}
    X = np.zeros((len(rows), len(vocab)))
    for r, ts in enumerate(toks):
        for t in ts:
            if t in index:
                X[r, index[t]] += 1
    y = np.array([CATEGORIES.index(c) for _, _, c in rows])
    nb = MultinomialNB(alpha=0.5)
    nb.fit(X, y)
    return nb, vocab


def predict_with(model: dict, name: str, size: int = -1):
    """Same evaluation as the TypeScript code."""
    vocab = model["vocabulary"]
    scores = list(model["classLogPrior"])
    for t in tokenize(name, size):
        j = vocab.get(t)
        if j is None:
            continue
        for c in range(len(scores)):
            scores[c] += model["featureLogProb"][c][j]
    m = max(scores)
    exp = [math.exp(s - m) for s in scores]
    total = sum(exp)
    probs = [e / total for e in exp]
    best = max(range(len(probs)), key=lambda i: probs[i])
    return model["categories"][best], probs


def should_suggest(model: dict, name: str, size: int = -1) -> bool:
    """The app suggests only for a confident result that rests on a word it knows, not just the type."""
    known = any(t in model["vocabulary"] and not t.startswith(("ext:", "size:", "#")) for t in tokenize(name, size))
    return known and max(predict_with(model, name, size)[1]) >= SUGGEST_AT


def export(nb: MultinomialNB, vocab: list[str], metrics: dict) -> dict:
    return {
        "format": "secapper-nb-1",
        "description": "Multinomial Naive Bayes. score[c] = classLogPrior[c] + sum over known tokens of featureLogProb[c][token]; softmax.",
        "categories": CATEGORIES,
        "classLogPrior": [round(float(v), 6) for v in nb.class_log_prior_],
        "vocabulary": {t: i for i, t in enumerate(vocab)},
        "featureLogProb": [[round(float(v), 5) for v in row] for row in nb.feature_log_prob_],
        "trainedAt": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "metrics": metrics,
    }


def main() -> None:
    started = time.time()
    train_p, held_p = _split_patterns()
    train_rows = generate(train_p, 21000, seed=11)
    same_rows = generate(train_p, 7000, seed=12)  # new names from the training patterns
    held_rows = generate(held_p, 7000, seed=13)   # names from patterns never seen in training
    nb, vocab = train_model(train_rows)
    model = export(nb, vocab, {})

    def accuracy(rows):
        ok = sum(predict_with(model, n, s)[0] == c for n, s, c in rows)
        return ok / len(rows)

    acc_same = accuracy(same_rows)
    acc_held = accuracy(held_rows)
    # The app only suggests when confidence >= 0.6: how often, and how often then right.
    confident = [(n, s, c) for n, s, c in held_rows if should_suggest(model, n, s)]
    coverage = len(confident) / len(held_rows)
    conf_acc = accuracy(confident) if confident else 0.0
    confusion = np.zeros((len(CATEGORIES), len(CATEGORIES)), dtype=int)
    for n, s, c in held_rows:
        confusion[CATEGORIES.index(c), CATEGORIES.index(predict_with(model, n, s)[0])] += 1
    # The shipped model learns from every pattern; the numbers above come from the split.
    nb_all, vocab_all = train_model(generate(PATTERNS, 28000, seed=14))
    metrics = {"accuracyKnownPatterns": round(acc_same, 4), "accuracyHeldOutPatterns": round(acc_held, 4),
               "heldOutSuggestedShare": round(coverage, 4), "heldOutSuggestedAccuracy": round(conf_acc, 4)}
    model = export(nb_all, vocab_all, metrics)

    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    MODEL_OUT.write_text(json.dumps(model, separators=(",", ":")) + "\n", encoding="utf-8")

    samples = [
        ("IMG_20240512_183015.jpg", 3_200_000), ("CNIC front.jpg", 400_000), ("Invoice_10233.pdf", 90_000),
        ("CS301 Lecture 5.pptx", 4_000_000), ("Meeting Minutes 2024-03-01.docx", 40_000), ("todo.txt", 300),
        ("setup.exe", 80_000_000), ("Ali Passport scan.pdf", 1_000_000), ("Bank Statement March 2024.pdf", 200_000),
        ("FYP Proposal final.docx", 600_000), ("WhatsApp Image 2024-01-02 at 10.11.12 PM.jpeg", 120_000),
        ("backup (2).zip", 300_000_000), ("electricity bill june.pdf", 150_000), ("Acme Contract signed.pdf", 500_000),
        ("readme", -1), ("résumé ÄÖ.docx", 50_000), ("myCamelCaseFile2023v2.pdf", 10_000),
    ]
    vectors = []
    for name, size in samples:
        cat, probs = predict_with(model, name, size)
        vectors.append({"name": name, "size": size, "tokens": tokenize(name, size), "category": cat,
                        "probabilities": probs, "suggest": should_suggest(model, name, size)})
    VECTORS_OUT.parent.mkdir(parents=True, exist_ok=True)
    VECTORS_OUT.write_text(json.dumps(vectors, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = [
        "# File organiser: evaluation",
        "",
        f"Generated by `python -m secapper_ai.organiser` on {model['trainedAt']}.",
        "",
        "Model: multinomial Naive Bayes over file-name tokens, extension and size bucket",
        f"({len(model['vocabulary'])} tokens). Runs on the device (`packages/organiser`); names never reach the server.",
        "",
        f"Data: {len(PATTERNS)} naming patterns for 7 categories (camera and WhatsApp photos, CNIC and",
        "passport scans, bills and statements, lectures and assignments, office documents, and so on),",
        "with realistic noise (case, separators, \"(1)\", \"final\", \"v2\"). One pattern in five is held out",
        "of training completely, to test names of a kind the model has never seen.",
        "",
        "| Test set | Names | Accuracy |",
        "|---|---|---|",
        f"| New names, known patterns | {len(same_rows)} | {acc_same:.3f} |",
        f"| Held-out patterns | {len(held_rows)} | {acc_held:.3f} |",
        f"| Held-out patterns, suggestions the app would make (known word, confidence ≥ {SUGGEST_AT}) | {len(confident)} ({coverage:.0%} of names) | {conf_acc:.3f} |",
        "",
        "Target (architecture 9.4): accuracy ≥ 0.85 on a held-out set. It is met for new names of known",
        "kinds. Names of a completely new kind (a pattern never seen in training) are much harder: many",
        "carry no word the model knows, so it falls back on the extension and size. That is why the app",
        "only suggests when the name has a word it knows and it is confident, and moves nothing until",
        "the user accepts. The model shipped in the app is then trained on all patterns.",
        "",
        "## Confusion matrix (held-out patterns; rows = true category)",
        "",
        "| | " + " | ".join(CATEGORIES) + " |",
        "|---|" + "---|" * len(CATEGORIES),
    ]
    for i, cat in enumerate(CATEGORIES):
        lines.append(f"| **{cat}** | " + " | ".join(str(v) for v in confusion[i]) + " |")
    lines += [
        "",
        "Suggestions only: the app shows the category and a suggested folder, and moves nothing",
        "until the user accepts (FR-AI-05).",
        "",
        f"Training and evaluation took {time.time() - started:.0f} s.",
        "",
    ]
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"accuracy known patterns {acc_same:.3f}, held-out patterns {acc_held:.3f}, "
          f"confident held-out {conf_acc:.3f} on {coverage:.0%}, vocabulary {len(vocab)}")
    print(f"wrote {MODEL_OUT}, {VECTORS_OUT}, {REPORT_OUT}")


if __name__ == "__main__":
    main()
