import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeJsonAtomic } from "../src/atomicFile.js";

const dirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "vmhq-atomic-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  while (dirs.length > 0) {
    rmSync(dirs.pop()!, { recursive: true, force: true });
  }
});

describe("writeJsonAtomic", () => {
  test("creates missing parent directories and writes with 0600 permissions", () => {
    const target = join(makeTempDir(), "nested", "dir", "state.json");
    writeJsonAtomic(target, { ok: true, count: 2 });

    expect(JSON.parse(readFileSync(target, "utf-8"))).toEqual({ ok: true, count: 2 });
    expect(existsSync(`${target}.tmp`)).toBe(false);
    expect(statSync(target).mode & 0o777).toBe(0o600);
  });

  test("tightens permissions even when a loose .tmp file already exists", () => {
    const dir = makeTempDir();
    const target = join(dir, "hosts.json");
    writeFileSync(`${target}.tmp`, "stale", { mode: 0o644 });

    writeJsonAtomic(target, { host: "pve" }, { pretty: true });

    const raw = readFileSync(target, "utf-8");
    expect(raw).toContain("\n");
    expect(JSON.parse(raw)).toEqual({ host: "pve" });
    expect(statSync(target).mode & 0o777).toBe(0o600);
  });
});
