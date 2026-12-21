# Secapper AI module (Phase 6)

Python code that trains and evaluates Secapper's three models, plus the small service that scores
account activity. Each model runs where its data already is, so nothing private is sent anywhere
just for AI:

| Model | What it does | Where it runs | Requirement |
|---|---|---|---|
| Isolation Forest, one per user, with rules | Flags unusual sign-ins, downloads and deletes | This service, called by the API server | FR-AI-01, FR-AI-02 |
| Gradient-boosted trees | Spots ransomware from 10-second windows of file activity | On the PC, in C# (`src/SecApper.Security/Ransomware/RansomwareClassifier.cs`) | FR-AI-03 (with FR-RAN-01 to 03) |
| Naive Bayes over file names | Suggests a folder and tags for each file | On the device, in TypeScript (`packages/organiser`) | FR-AI-05 |

The security score and recommendations (FR-AI-04) and the storage report (FR-AI-06) are plain
rules in the API server (`server/src/routes/insights.ts`), so they need nothing from here.

All models are trained on **simulated** data: there is no real user data or real malware in this
repository. The reports in `reports/` state what that does and does not prove.

## Set up

```powershell
cd ai
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest -q
```

## Train and evaluate

| Command | Writes |
|---|---|
| `python -m secapper_ai.train_ransomware` | `models/ransomware-model.json` (also copied into `src/SecApper.Security/Ransomware/`), `models/ransomware-vectors.json`, `reports/ransomware-evaluation.md` |
| `python -m secapper_ai.organiser` | `packages/organiser/src/model.json`, `packages/organiser/test/vectors.json`, `reports/organiser-evaluation.md` |
| `python -m secapper_ai.eval_anomaly` | `reports/anomaly-evaluation.md` |

The vectors files hold inputs with the Python model's answers. The C# and TypeScript tests check
that they give the same answers, so a model retrained here cannot silently drift from the apps.

## Results (latest run)

- **Ransomware:** recall 0.999 and no false positives on 7,900 test windows (5,500 normal, including
  photo imports, unzipping, compiling and mass deletes). Trained without slow attacks, it still
  caught 89.5% of them. The old fixed rules alone raised 2,326 false alarms on the same windows, so
  the app now alerts on the model, and the rules only explain an alert. On a real Windows folder,
  the desktop test `SimulatedAttackIsCaughtWithinFiveSeconds` encrypts files in place and the
  app locks within five seconds.
- **Unusual activity:** precision 0.886 and recall 0.957 over 60 simulated users (37 false alerts in
  3,660 windows). For a user's first 14 days, before there is enough history, only the rules run:
  precision 1.000, recall 0.897.
- **File organiser:** 0.995 accurate on new names that follow known patterns. On naming patterns it
  never saw it is only 0.512 accurate, so the app suggests a folder only when it recognises a word
  and is at least 80% sure: 38% of such names get a suggestion, 74% of them right. Nothing moves
  until the user accepts.

## The scoring service

```powershell
$env:AI_SERVICE_TOKEN = '<a long random value>'
.venv\Scripts\python -m uvicorn secapper_ai.app:app --port 8000
```

- `GET /health`
- `POST /v1/anomaly/score` with the user's history windows and the new window; the answer has a
  score from 0 to 1, the method (`model` or `rules`) and plain-language reasons.
  The request must carry `X-AI-Token`. Without `AI_SERVICE_TOKEN`, only requests from this
  machine are accepted.

The API server uses it when `AI_SERVICE_URL` (and, in production, `AI_SERVICE_TOKEN`) are set.
Without them, or if the service does not answer within 4 seconds, the server scores with the same
rules in TypeScript, so alerts keep working. A score of 0.6 raises an alert, 0.7 makes it high, and
0.8 also makes every device ask for the vault passphrase again.

The windows hold times, counts, sizes, device and country only: never file names or contents
(FR-AI-07). Each alert carries its reasons, and each AI feature can be turned off (FR-AI-08).
