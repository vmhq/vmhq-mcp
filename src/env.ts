/**
 * Side-effect-free helpers for parsing common environment variable shapes.
 * Kept separate from config.ts and oauth/state.ts so any module can read
 * typed env values without triggering startup validation or state loading.
 */

export function readPositiveNumberEnv(name: string, fallback: number, unitLabel?: string): number {
  const raw = process.env[name];
  if (!raw) return fallback;

  const value = Number(raw);
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(unitLabel ? `${name} must be a positive number of ${unitLabel}.` : `${name} must be a positive number.`);
  }

  return value;
}

export function readNonNegativeNumberEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;

  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0) {
    throw new Error(`${name} must be a non-negative number.`);
  }

  return value;
}

const TRUTHY_FLAG_VALUES = new Set(["true", "1", "yes", "on"]);
const FALSY_FLAG_VALUES = new Set(["false", "0", "no", "off"]);

export function readBooleanEnv(
  name: string,
  defaultValue: boolean,
  readEnv: (name: string, fallback?: string) => string = (envName, fallback) => process.env[envName] ?? fallback ?? "",
): boolean {
  const trimmed = readEnv(name).trim();
  if (!trimmed) return defaultValue;

  const lower = trimmed.toLowerCase();
  if (TRUTHY_FLAG_VALUES.has(lower)) return true;
  if (FALSY_FLAG_VALUES.has(lower)) return false;

  throw new Error(`${name} must be a boolean (true/false/1/0). Got: ${trimmed}`);
}

export function readCsvEnv(name: string, options?: { lowercase?: boolean }): string[] {
  return (process.env[name] ?? "")
    .split(",")
    .map((entry) => {
      const trimmed = entry.trim();
      return options?.lowercase ? trimmed.toLowerCase() : trimmed;
    })
    .filter(Boolean);
}
