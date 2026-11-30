import { readRepoFile, readRepoJson } from './repo';

/** Reads a file under test/vectors/ as UTF-8 text. */
export function readVectorText(relativePath: string): string {
  return readRepoFile(`test/vectors/${relativePath}`);
}

/** Reads and parses a JSON object under test/vectors/. */
export function readVectorJson(relativePath: string): Record<string, unknown> {
  return readRepoJson(`test/vectors/${relativePath}`);
}

/**
 * Walks own members of nested JSON objects and returns the value at `path`;
 * throws when a step is missing or not an object.
 */
export function vectorValue(source: Record<string, unknown>, ...path: string[]): unknown {
  let current: unknown = source;
  for (const name of path) {
    if (typeof current !== 'object' || current === null || !Object.hasOwn(current, name)) {
      throw new Error(`vector has no member ${path.join('.')}`);
    }
    current = (current as Record<string, unknown>)[name];
  }
  return current;
}

/** Like {@link vectorValue}, but the value must be a string. */
export function vectorString(source: Record<string, unknown>, ...path: string[]): string {
  const value = vectorValue(source, ...path);
  if (typeof value !== 'string') throw new Error(`vector member ${path.join('.')} is not a string`);
  return value;
}

/** Like {@link vectorValue}, but the value must be a JSON object. */
export function vectorObject(
  source: Record<string, unknown>,
  ...path: string[]
): Record<string, unknown> {
  const value = vectorValue(source, ...path);
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error(`vector member ${path.join('.')} is not an object`);
  }
  return value as Record<string, unknown>;
}
