/**
 * Dotted-path field projection for JSON API responses, with prototype-pollution
 * guards and Miniflux `{ total, entries }` list-wrapper awareness.
 */

export type ParsedField = { raw: string; path: string[] };

/** Segments that must never be traversed or written via field paths. */
const FORBIDDEN_FIELD_PATH_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

/** Walks a dotted path (e.g. ["feed", "title"]) into a plain object. */
function getByPath(record: Record<string, unknown>, path: string[]): { found: boolean; value?: unknown } {
  let current: unknown = record;

  for (const key of path) {
    if (current === null || typeof current !== "object" || Array.isArray(current)) {
      return { found: false };
    }

    const obj = current as Record<string, unknown>;
    if (!Object.hasOwn(obj, key)) {
      return { found: false };
    }

    current = obj[key];
  }

  return { found: true, value: current };
}

/** Sets a dotted path into a plain object, creating intermediate objects as needed. */
function setByPath(target: Record<string, unknown>, path: string[], value: unknown): void {
  let current = target;

  for (let i = 0; i < path.length - 1; i++) {
    const key = path[i]!;
    if (current[key] === null || typeof current[key] !== "object" || Array.isArray(current[key])) {
      current[key] = {};
    }
    current = current[key] as Record<string, unknown>;
  }

  current[path[path.length - 1]!] = value;
}

export function parseFields(fields: string[]): ParsedField[] {
  return fields
    .map((field) => ({ raw: field, path: field.split(".") }))
    .filter(({ path }) => path.every((segment) => !FORBIDDEN_FIELD_PATH_SEGMENTS.has(segment)));
}

export function filterFields(data: unknown, parsedFields: ParsedField[]): unknown {
  if (Array.isArray(data)) {
    return data.map((item) => filterFields(item, parsedFields));
  }

  if (data !== null && typeof data === "object") {
    // Miniflux entry lists are wrapped as {total, entries: [...]}. Apply the
    // field filter inside entries and preserve total so callers can paginate.
    const record = data as Record<string, unknown>;
    if (Array.isArray(record.entries) && typeof record.total === "number") {
      return {
        total: record.total,
        entries: filterFields(record.entries, parsedFields),
      };
    }

    const filtered: Record<string, unknown> = {};
    for (const { raw, path } of parsedFields) {
      // Literal key first: response keys can themselves contain dots, so a
      // dotted top-level key must match before being treated as a nested path.
      if (Object.hasOwn(record, raw)) {
        filtered[raw] = record[raw];
        continue;
      }
      const { found, value } = getByPath(record, path);
      if (found) {
        setByPath(filtered, path, value);
      }
    }
    return filtered;
  }

  return data;
}
