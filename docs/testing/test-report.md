# Secapper test report (Phase 7)

Run: 21 December 2026, branch `feature/phase-4-sync`.
Machine: Windows 10 (1909) laptop, 8 logical processors, 16 GB RAM (about 2 GB free during the runs).
Node 24.18, .NET 8, Python 3.12.
Live tests use the local API (`server/`, `npm run dev:local`: in-memory MongoDB, local blob storage,
development sign-in). Firebase, Azure and a real Android phone were not used. Section 5 lists what
still needs them.
Security findings are in [security-review.md](security-review.md).

## 1. Results by suite

| Suite | Kind | Tests | Result | Line coverage |
|---|---|---|---|---|
| API server (`server/test`) | integration, in-memory MongoDB | 56 | all pass | 91.7% (branches 82.1%) |
| Crypto, TypeScript (`packages/crypto`) | unit, shared test vectors | 15 | all pass | 99.0% |
| Crypto, C# (`SecApper.Crypto.Tests`) | unit, shared vectors, performance budgets | 16 | all pass | 96.6% |
| Cloud client, TypeScript (`packages/cloud`) | system, against the local API | 12 | all pass | 99.7%¹ (branches 69.4%) |
| Organiser (`packages/organiser`) | unit | 2 | all pass | 91.7% |
| Desktop cloud (`SecApper.Cloud.Tests`) | system, against the local API | 27 | all pass | 53.4% of `SecApper.Cloud` |
| Sync engine (`SecApper.Sync.Tests`) | system, two simulated PCs | 12 | all pass | 84.1% |
| Desktop app (`SecApper.FolderLocker.Tests`) | unit and integration, including a real folder attack | 78 | all pass | not measured |
| AI (`ai/tests`) | unit, model checks | 11 | all pass | not measured |
| Desktop UI, phone UI | build and type check | n/a | builds | n/a |

Counts are from the Phase 8 runs (December 2026). Coverage figures are from the Phase 7 coverage run.
| API contract (`docs/api/openapi.yaml`) | Redocly lint | n/a | valid (21 warnings, all "no 4xx response listed") | n/a |

¹ Node's V8 coverage, mapped back to TypeScript. The branch figure is the more reliable one here.

**NFR-MNT-02 (70% or more for the crypto libraries, the sync engine and the API): met.**
Crypto 99.0% and 96.6%, sync 84.1%, API 91.7%. The desktop cloud client is below 70%, because its
Firebase paths need a Firebase project; it is not one of the components NFR-MNT-02 names.

Commands, from the repository root (set `TMP`/`TEMP` to a drive with space: MongoDB for tests
needs about 200 MB a run):

```
cd server;  npx tsx --test --test-concurrency=1 --experimental-test-coverage --test-coverage-include='src/**' test/*.test.ts
cd packages/crypto;  npx tsx --test --experimental-test-coverage --test-coverage-include='src/**' test/*.test.ts
dotnet test src/SecApper.Sync.Tests --collect:"XPlat Code Coverage"     # with SECAPPER_TEST_API_URL set
```

## 2. What the tests cover (Phase 7 additions)

| Area | Test | Checks |
|---|---|---|
| Two-step sign-in (FR-ACC-04) | `server/test/security.test.ts` | RFC 6238 test vector; turning it on; sign-in stops at the second step; 5 wrong codes end the attempt (`429`); a forged pending credential is refused; refresh tokens; turning it off needs a sign-in from the last 5 minutes |
| | `packages/cloud/test/client.test.ts`, `SecApper.Cloud.Tests` | The same flow through the phone and desktop clients: turn on, sign in on a second device with a code, turn off with password and code |
| | Browser check of the phone app | Turn on from Settings (setup key shown), sign out, sign in: the code screen appears; a wrong code is refused; the right code opens the unlock screen |
| Rate limits (NFR-SEC-04) | `security.test.ts` | Key changes `429` after the per-user limit; per-device limit; failed sign-ins from one address block that address, valid tokens included; development sign-in limit |
| Data isolation (NFR-SEC-02) | `security.test.ts` | A second user gets `404` (or `400` for a bad body) on 15 of the first user's endpoints. Lists, the change feed, activity and alerts never show the other user's data |
| Security score | `server/test/ai.test.ts` | "Turn on two-step sign-in" is recommended until it is on |

## 3. Performance (NFR-PER-01 to NFR-PER-06)

Measured with `packages/cloud/bench/perf.ts` (local API, per-device rate limit raised so the
numbers show the server, not the limiter), `SecApper.Crypto.Tests/PerformanceTests.cs`, the
ransomware end-to-end test, and the built desktop app. Client, API and database all ran on the
same laptop, which makes the API figures pessimistic.

| Requirement | Target | Measured | Result |
|---|---|---|---|
| NFR-PER-01 Opening the vault (Argon2id, 64 MiB, 3 passes) | < 2 s on a PC, < 4 s on a phone | PC: 0.33 s median (C#), 0.40 s (TypeScript). Phone: not measured (no device) | met on PC |
| NFR-PER-02 Encryption overhead on transfers | ≤ 20% | C#: sealing 32 MiB takes 170 ms (188 MiB/s), 6.3% of sending it at 100 Mbit/s; most of that is the duplicate-detection hash (150 ms). TypeScript: 306 ms, 11.4% at 100 Mbit/s, 2.3% at 20 Mbit/s | met |
| NFR-PER-03 Folder of 1,000 items appears | < 1 s | 0.43 s first load, 0.55 s median of later loads (API call plus decrypting every name) | met |
| NFR-PER-04 API p95, 50 users at once | < 300 ms | p95 234 ms (p50 64 ms, p99 321 ms), 8,055 requests in 30 s (268 a second), no errors. Per endpoint p95: account 184, list 208, devices 142, alerts 136, activity 190, change feed from the start 329 ms | met overall; replaying the whole change feed is the slowest call |
| NFR-PER-05 Ransomware detected and stopped | < 5 s | 0.25 s from the start of a simulated attack on a real folder (model probability 1.00) | met |
| NFR-PER-06 Desktop app at idle | < 250 MB, < 2% CPU | 0.07% CPU over 60 s; private memory 48 MB for the app and 223 MB including its 6 WebView2 processes (working set 475 MB, which counts shared pages more than once) | met |

## 4. Problems found by testing and fixed

| Where | Problem | Fix |
|---|---|---|
| Phone app | At start-up the session was sometimes read before the secure-storage key prefix was set, so a signed-in phone showed the sign-in screen after a restart. | Every secure-storage call waits for the prefix (`mobile/src/lib/platform.ts`). |
| Phone app | Actions that return nothing (turning on two-step sign-in, Panic Lock, changing the passphrase, restoring from trash, deleting forever, accepting an organiser suggestion, dismissing a tip, saving the server address, password reset) did their work, but the screen treated them as failed and did not update. | New `succeeded()` helper in `store.ts`, used by those screens. |
| Desktop app | Bridge, navigation and CSP findings F1 to F3. | See the security review. |
| Test setup | The local API's sign-in limit (10 a minute) made the client suites fail when run together. | `dev:local` uses 300 by default; production keeps 10. |

## 5. Not tested yet

- Real Firebase Authentication (email verification, password reset, TOTP with Google's servers).
  The client code follows Google's REST documentation; the development server copies its steps.
- Azure Blob Storage and Azure App Service. Local storage uses the same signed-link rules.
- The Android build on a phone: biometric unlock, the Keystore, screenshot blocking, and opening
  vault time on a mid-range phone (NFR-PER-01).
- Load with the database on its own server, and over the internet.
- The AI service deployed separately (the server's built-in rules were used).
