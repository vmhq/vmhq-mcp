import { chmodSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

/**
 * Persists a JSON payload atomically with owner-only (0600) permissions.
 * Writes to a sibling `.tmp` file, enforces 0600 even if an earlier run left
 * looser permissions behind, and renames over the target path.
 */
export function writeJsonAtomic(filePath: string, data: unknown, options?: { pretty?: boolean }): void {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp`;
  const serialized = options?.pretty ? JSON.stringify(data, null, 2) : JSON.stringify(data);
  writeFileSync(tmp, serialized, { encoding: "utf-8", mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, filePath);
}
