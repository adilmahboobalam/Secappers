import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { classify, suggest, tokenize } from '../src/index';

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8')) as Array<{
  name: string; size: number; tokens: string[]; category: string; probabilities: number[]; suggest: boolean;
}>;

test('same tokens, category and probabilities as the Python reference', () => {
  assert.ok(vectors.length >= 10);
  for (const v of vectors) {
    assert.deepEqual(tokenize(v.name, v.size), v.tokens, v.name);
    const c = classify(v.name, v.size);
    assert.equal(c.category, v.category, v.name);
    assert.equal(c.suggest, v.suggest, v.name);
    const probs = Object.values(c.probabilities);
    v.probabilities.forEach((p, i) => assert.ok(Math.abs(probs[i]! - p) < 1e-9, `${v.name} ${i}`));
  }
});

test('suggestions: folder and year tag; nothing for names it cannot read', () => {
  const s = suggest('Bank Statement March 2024.pdf', 200_000);
  assert.ok(s);
  assert.equal(s.category, 'finance');
  assert.equal(s.folder, 'Finance');
  assert.deepEqual(s.tags, ['Finance', '2024']);
  assert.equal(suggest('x7.bin', 500), null);
});
