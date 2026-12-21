import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { isCommonPassphrase } from '../src/index.js';

describe('common passphrases (FR-VLT-01)', () => {
  it('refuses well-known passwords with digits or symbols added', () => {
    for (const p of ['Password@2026', 'password1234', 'Pakistan123456', 'qwertyuiop!', 'trustno199', 'Secapper2027!', '1234567890', 'aaaaaaaaaaaa', 'iloveyou12345', 'TRUSTNO1', 'My Password 2026', '9876543210'])
      assert.equal(isCommonPassphrase(p), true, p);
  });
  it('accepts ordinary passphrases', () => {
    for (const p of ['correct horse battery', 'test vault phrase 2026', 'first passphrase 123', 'Blue-Kettle-Rain-77', 'lahore rooftop mangoes'])
      assert.equal(isCommonPassphrase(p), false, p);
  });
});
