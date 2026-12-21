// File organiser (FR-AI-05) on the phone. Names are decrypted here and classified here: they
// never leave the device. Nothing moves until the user accepts a suggestion.
import type { SecapperClient, VaultItem } from '@secapper/cloud';
import { FOLDER_NAMES, SENSITIVE, suggest, type Suggestion } from '@secapper/organiser';

export interface FileSuggestion {
  item: VaultItem;
  path: string;
  suggestion: Suggestion;
}

const MAX_FILES = 2000;

/** Every file in the vault with its folder path, walking folders breadth first. */
async function allFiles(c: SecapperClient): Promise<Array<{ item: VaultItem; path: string }>> {
  const out: Array<{ item: VaultItem; path: string }> = [];
  const queue: Array<{ id: string | null; path: string }> = [{ id: null, path: '' }];
  while (queue.length && out.length < MAX_FILES) {
    const { id, path } = queue.shift()!;
    for (const item of await c.list(id)) {
      if (item.type === 'folder') queue.push({ id: item.itemId, path: `${path}/${item.name}` });
      else out.push({ item, path });
    }
  }
  return out;
}

/**
 * Suggestions for files not already in their suggested folder, and how many ID or finance files
 * sit outside the protected folders (reported for the security score: only the count is sent).
 */
export async function organiserScan(c: SecapperClient): Promise<{ suggestions: FileSuggestion[]; sensitiveLoose: number; scanned: number }> {
  const files = await allFiles(c);
  const suggestions: FileSuggestion[] = [];
  let sensitiveLoose = 0;
  for (const f of files) {
    if (f.item.nameUnreadable) continue;
    const s = suggest(f.item.name, f.item.size);
    if (!s) continue;
    const inPlace = f.path.split('/').includes(s.folder);
    if (inPlace) continue;
    if (SENSITIVE.includes(s.category)) sensitiveLoose++;
    if (s.category !== 'other') suggestions.push({ item: f.item, path: f.path || '/', suggestion: s });
  }
  suggestions.sort((a, b) => Number(SENSITIVE.includes(b.suggestion.category)) - Number(SENSITIVE.includes(a.suggestion.category)) || b.suggestion.confidence - a.suggestion.confidence);
  await c.reportDevice({ sensitiveUnlocked: sensitiveLoose }).catch(() => undefined);
  return { suggestions, sensitiveLoose, scanned: files.length };
}

/** Moves a file into its suggested folder at the top of the vault, creating the folder if needed. */
export async function acceptSuggestion(c: SecapperClient, s: FileSuggestion): Promise<void> {
  const name = FOLDER_NAMES[s.suggestion.category];
  const top = await c.list(null);
  const folder = top.find((i) => i.type === 'folder' && i.name === name) ?? (await c.createFolder(null, name));
  await c.move(s.item.itemId, folder.itemId);
}
