# @secapper/crypto

TypeScript implementation of the Secapper encryption format v1
([`docs/design/encryption-spec.md`](../../docs/design/encryption-spec.md)). It uses only WebCrypto
and `hash-wasm` (Argon2id), so the same code runs in the Android app (Phase 5) and in browsers.

The desktop app uses the C# implementation in `src/SecApper.Crypto`. Both are checked against the
same test vectors ([`docs/design/crypto-test-vectors.json`](../../docs/design/crypto-test-vectors.json)),
so a file encrypted on one opens on the other.

```powershell
cd packages/crypto
npm install
npm test
```

Main functions: `createVault`, `unlockWithPassphrase`, `unlockWithRecoveryKey`, `rewrapMasterKey`,
`deriveSubkeys`, `encryptName` / `decryptName`, `wrapFileKey` / `unwrapFileKey`,
`encryptFile` / `decryptFile`, `encryptChunk` / `decryptChunk`, `dedupHash`,
`formatRecoveryKey` / `parseRecoveryKey`, `sealToPublicKey` / `openSealed`.
