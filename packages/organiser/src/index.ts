// File organiser (FR-AI-05): puts a file in a category from its name, type and size, on the device.
// Names are encrypted in the cloud, so this never runs on the server. Trained by
// ai/secapper_ai/organiser.py, which writes model.json and test/vectors.json.
import model from './model.json';

export const CATEGORIES = ['documents', 'photos', 'ids', 'finance', 'study', 'work', 'other'] as const;
export type Category = (typeof CATEGORIES)[number];

/** IDs and money: the security score asks for these to be in locked folders. */
export const SENSITIVE: readonly Category[] = ['ids', 'finance'];

export const CATEGORY_LABELS: Record<Category, string> = {
  documents: 'Documents',
  photos: 'Photos & videos',
  ids: 'ID documents',
  finance: 'Finance',
  study: 'Study',
  work: 'Work',
  other: 'Other',
};

/** Folder suggested for each category. */
export const FOLDER_NAMES: Record<Category, string> = {
  documents: 'Documents',
  photos: 'Photos',
  ids: 'IDs',
  finance: 'Finance',
  study: 'Study',
  work: 'Work',
  other: 'Other',
};

/** Suggestions need this confidence and a word the model knows (see the evaluation report). */
export const SUGGEST_AT = 0.8;

function sizeBucket(size: number): string {
  if (size < 0) return 'size:unknown';
  const limits: Array<[number, string]> = [[100_000, 'tiny'], [1_000_000, 'small'], [10_000_000, 'medium'], [200_000_000, 'large']];
  for (const [limit, name] of limits) if (size < limit) return `size:${name}`;
  return 'size:huge';
}

/** Tokens of a file name. Same steps as tokenize() in organiser.py. */
export function tokenize(name: string, size = -1): string[] {
  const dot = name.lastIndexOf('.');
  let stem = name;
  let ext = '';
  if (dot > 0 && dot < name.length - 1) {
    stem = name.slice(0, dot);
    ext = name.slice(dot + 1).toLowerCase();
  }
  stem = stem.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
  const tokens: string[] = [];
  for (const part of stem.split(/[^a-z0-9]+/)) {
    if (!part) continue;
    for (const piece of part.match(/[a-z]+|[0-9]+/g) ?? []) {
      if (/^[0-9]+$/.test(piece)) {
        if (piece.length === 4 && (piece.startsWith('19') || piece.startsWith('20'))) tokens.push('#year');
        else if (piece.length >= 8) tokens.push('#longnum');
        else tokens.push('#num');
      } else if (piece.length >= 2) {
        tokens.push(piece);
      }
    }
  }
  tokens.push(ext ? `ext:${ext}` : 'ext:none');
  tokens.push(sizeBucket(size));
  return tokens;
}

interface Model {
  categories: string[];
  classLogPrior: number[];
  vocabulary: Record<string, number>;
  featureLogProb: number[][];
}
const m = model as Model;

export interface Classification {
  category: Category;
  confidence: number;
  probabilities: Record<Category, number>;
  /** True when the app should offer this as a suggestion. */
  suggest: boolean;
}

export function classify(name: string, size = -1): Classification {
  const scores = [...m.classLogPrior];
  let knownWord = false;
  for (const t of tokenize(name, size)) {
    const j = m.vocabulary[t];
    if (j === undefined) continue;
    if (!t.startsWith('ext:') && !t.startsWith('size:') && !t.startsWith('#')) knownWord = true;
    for (let c = 0; c < scores.length; c++) scores[c]! += m.featureLogProb[c]![j]!;
  }
  const max = Math.max(...scores);
  const exp = scores.map((s) => Math.exp(s - max));
  const total = exp.reduce((a, b) => a + b, 0);
  const probs = exp.map((e) => e / total);
  let best = 0;
  for (let i = 1; i < probs.length; i++) if (probs[i]! > probs[best]!) best = i;
  const probabilities = Object.fromEntries(m.categories.map((c, i) => [c, probs[i]!])) as Record<Category, number>;
  const confidence = probs[best]!;
  return { category: m.categories[best] as Category, confidence, probabilities, suggest: knownWord && confidence >= SUGGEST_AT };
}

export interface Suggestion {
  category: Category;
  confidence: number;
  folder: string;
  tags: string[];
}

/** A suggestion for one file, or null when the model is not sure enough. Nothing moves until the user accepts. */
export function suggest(name: string, size = -1): Suggestion | null {
  const c = classify(name, size);
  if (!c.suggest) return null;
  const tags: string[] = [CATEGORY_LABELS[c.category]];
  const year = /(?:^|[^0-9])((?:19|20)[0-9]{2})(?:[^0-9]|$)/.exec(name)?.[1];
  if (year) tags.push(year);
  return { category: c.category, confidence: c.confidence, folder: FOLDER_NAMES[c.category], tags };
}

/** Files suggested per category, for the Insights screen and the security score. */
export function summarise(files: Array<{ name: string; size: number }>) {
  const byCategory = Object.fromEntries(CATEGORIES.map((c) => [c, 0])) as Record<Category, number>;
  for (const f of files) {
    const s = suggest(f.name, f.size);
    if (s) byCategory[s.category]++;
  }
  return byCategory;
}
