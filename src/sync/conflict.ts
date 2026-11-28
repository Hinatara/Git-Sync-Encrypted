import { ConflictFile } from "../types";

/**
 * Produce a simple line-by-line diff summary between ours and theirs.
 * Used in the conflict modal to help the user decide.
 *
 * NOTE (encrypted mode): GitSync.buildConflicts already decrypts both blobs
 * in memory before building ConflictFile, so this still diffs PLAINTEXT.
 * The modal additionally warns that picking a side discards the other
 * side's changes to that file entirely — there is no line-level merge for
 * encrypted files.
 */
export function diffSummary(conflict: ConflictFile): string {
  const oursLines   = conflict.ours.split("\n");
  const theirsLines = conflict.theirs.split("\n");

  const maxLen = Math.max(oursLines.length, theirsLines.length);
  const diffLines: string[] = [];

  for (let i = 0; i < maxLen; i++) {
    const a = oursLines[i]   ?? "";
    const b = theirsLines[i] ?? "";
    if (a !== b) {
      diffLines.push(`Line ${i + 1}:`);
      if (a) diffLines.push(`  - ${a}`);
      if (b) diffLines.push(`  + ${b}`);
    }
  }

  return diffLines.length > 0
    ? diffLines.join("\n")
    : "(files are identical — safe to accept either)";
}
