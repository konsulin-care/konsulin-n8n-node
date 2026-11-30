/**
 * Rules of the forbidden-content check (part of `qc --secrets`). The check
 * cannot name what it guards against, so it works by allowlist (URL hosts)
 * and by shape (key material, credential files), plus an optional local
 * denylist that never leaves the maintainer's machine.
 *
 * Findings carry a path, a line and a rule id, never the matched text.
 */
import { CheckError } from './io.mts';
import { isBinary } from './repo-files.mts';

/** One rule hit; line 0 means the path itself. */
export interface Finding {
  path: string;
  line: number;
  rule: string;
}

/** A compiled denylist pattern and its line in the denylist file. */
export interface DenylistPattern {
  line: number;
  pattern: RegExp;
}

/** Hosts any tracked file may link to. */
const ALLOWED_HOSTS: ReadonlySet<string> = new Set([
  'github.com',
  'docs.github.com',
  'docs.n8n.io',
  'n8n.io',
  'www.npmjs.com',
  // The npm registry: lockfile `resolved` URLs and the rule that pins them.
  'registry.npmjs.org',
  'nodejs.org',
  'www.rfc-editor.org',
  'datatracker.ietf.org',
  'docs.renovatebot.com',
  'mise.jdx.dev',
  'json.schemastore.org',
  'opensource.org',
  'semver.org',
  'www.conventionalcommits.org',
  'proxy.golang.org',
  'sum.golang.org',
  'pkg.go.dev',
  'keepachangelog.com',
  // XML namespace of SVG icons (xmlns="http://www.w3.org/2000/svg").
  'www.w3.org',
]);

/** Reserved example domains (RFC 2606), allowed with any subdomain. */
const EXAMPLE_DOMAINS = ['example.com', 'example.org', 'example.net'];

/** Loopback hosts, allowed only in test files. */
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(['localhost', '127.0.0.1', '[::1]']);

/** The only host lockfile `resolved` URLs may point at. */
const LOCKFILE_REGISTRY = 'https://registry.npmjs.org/';

const URL_AUTHORITY = /\b(?:https?|wss?):\/\/([^\s/?#"'`<>\\]*)/gi;
const LOCKFILE_RESOLVED = /^\s*"resolved":\s*"([^"]*)"/gm;
const PRIVATE_KEY_BLOCK =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-\d+:/g;
const JWK_PRIVATE_MEMBER = /["']?\bd["']?\s*:\s*["'`][A-Za-z0-9_+/=-]{20,}["'`]/g;
const JWK_KTY_MEMBER = /["']?\bkty["']?\s*:/;
const NPMRC_CREDENTIAL = /_auth|_password|\/\/\S*:_/;

/** True for test sources and test-only trees, where loopback URLs are fine. */
export function isTestPath(path: string): boolean {
  return /^(?:test|e2e)\//.test(path) || /\.test\.[cm]?[jt]s$/.test(path);
}

function isVectorPath(path: string): boolean {
  return path.startsWith('test/vectors/');
}

function basename(path: string): string {
  return path.slice(path.lastIndexOf('/') + 1);
}

/** Maps string offsets to 1-based line numbers. */
function lineIndex(text: string): (offset: number) => number {
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return (offset) => {
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if ((starts[mid] ?? 0) <= offset) low = mid;
      else high = mid - 1;
    }
    return low + 1;
  };
}

/** The literal host of a URL authority, lowercased; '' when it is not a literal. */
function hostOf(authority: string): string {
  const hostPort = authority.slice(authority.lastIndexOf('@') + 1);
  if (hostPort.startsWith('[')) {
    const end = hostPort.indexOf(']');
    return end === -1 ? hostPort.toLowerCase() : hostPort.slice(0, end + 1).toLowerCase();
  }
  const literal = /^[A-Za-z0-9._-]*/.exec(hostPort)?.[0] ?? '';
  return literal.replace(/\.+$/, '').toLowerCase();
}

/** True when `host` is on the allowlist for a file at `path`. */
export function isAllowedHost(host: string, path: string): boolean {
  if (ALLOWED_HOSTS.has(host) || host.endsWith('.example')) return true;
  if (EXAMPLE_DOMAINS.some((domain) => host === domain || host.endsWith(`.${domain}`))) {
    return true;
  }
  return LOOPBACK_HOSTS.has(host) && isTestPath(path);
}

/** Rule `url-host`: every literal http(s)/ws(s) URL host must be allowlisted. */
export function findUrlHostViolations(path: string, text: string): Finding[] {
  const lineOf = lineIndex(text);
  const findings: Finding[] = [];
  if (path === 'package-lock.json') {
    // npm writes third-party funding and deprecation URLs into the lockfile;
    // only where packages come from matters.
    for (const match of text.matchAll(LOCKFILE_RESOLVED)) {
      if (!(match[1] ?? '').startsWith(LOCKFILE_REGISTRY)) {
        findings.push({ path, line: lineOf(match.index), rule: 'url-host' });
      }
    }
    return findings;
  }
  for (const match of text.matchAll(URL_AUTHORITY)) {
    const host = hostOf(match[1] ?? '');
    if (host !== '' && !isAllowedHost(host, path)) {
      findings.push({ path, line: lineOf(match.index), rule: 'url-host' });
    }
  }
  return findings;
}

/** The `{...}` object literal enclosing `offset` (naive brace matching), or ''. */
function enclosingObject(text: string, offset: number): string {
  let depth = 0;
  let start = -1;
  for (let i = offset - 1; i >= 0; i -= 1) {
    const char = text[i];
    if (char === '}') depth += 1;
    else if (char === '{') {
      if (depth === 0) {
        start = i;
        break;
      }
      depth -= 1;
    }
  }
  if (start === -1) return '';
  depth = 0;
  for (let i = offset; i < text.length; i += 1) {
    const char = text[i];
    if (char === '{') depth += 1;
    else if (char === '}') {
      if (depth === 0) return text.slice(start, i + 1);
      depth -= 1;
    }
  }
  return '';
}

/** Rules `private-key-block` and `private-jwk`: no private keys in text files. */
export function findPrivateKeyMaterial(path: string, text: string): Finding[] {
  const lineOf = lineIndex(text);
  const findings: Finding[] = [];
  for (const match of text.matchAll(PRIVATE_KEY_BLOCK)) {
    findings.push({ path, line: lineOf(match.index), rule: 'private-key-block' });
  }
  for (const match of text.matchAll(JWK_PRIVATE_MEMBER)) {
    if (JWK_KTY_MEMBER.test(enclosingObject(text, match.index))) {
      findings.push({ path, line: lineOf(match.index), rule: 'private-jwk' });
    }
  }
  return findings;
}

/** Files that are never tracked, wherever they sit. */
const ALWAYS_FORBIDDEN: ReadonlySet<string> = new Set([
  '.env',
  // The maintainer's local denylist.
  '.forbidden-local.txt',
  // gitleaks would honour it and suppress findings beyond the config allowlist.
  '.gitleaksignore',
]);

/**
 * Rule `forbidden-file`: env files, key files, the local denylist and
 * gitleaks ignore files are never tracked (key files may sit in test/vectors/).
 */
export function findForbiddenFile(path: string): Finding[] {
  const name = basename(path);
  const always = ALWAYS_FORBIDDEN.has(name) || name.startsWith('.env.');
  const keyFile = /\.(?:pem|key|p12|pfx)$/i.test(name) || name.startsWith('id_');
  return always || (keyFile && !isVectorPath(path))
    ? [{ path, line: 0, rule: 'forbidden-file' }]
    : [];
}

/** Rule `npmrc-credentials`: no registry credentials in any .npmrc. */
export function findNpmrcCredentials(path: string, text: string): Finding[] {
  if (basename(path) !== '.npmrc') return [];
  const findings: Finding[] = [];
  text.split('\n').forEach((line, index) => {
    if (NPMRC_CREDENTIAL.test(line)) {
      findings.push({ path, line: index + 1, rule: 'npmrc-credentials' });
    }
  });
  return findings;
}

/**
 * Parses the local denylist: one case-insensitive regular expression per
 * line; blank lines and `#` comments are skipped. An invalid pattern is
 * reported by line number only, since the file holds private identifiers.
 */
export function parseDenylist(text: string): DenylistPattern[] {
  const patterns: DenylistPattern[] = [];
  text.split('\n').forEach((raw, index) => {
    const source = raw.trim();
    if (source === '' || source.startsWith('#')) return;
    try {
      patterns.push({ line: index + 1, pattern: new RegExp(source, 'i') });
    } catch {
      throw new CheckError(`.forbidden-local.txt line ${String(index + 1)}: invalid pattern`);
    }
  });
  return patterns;
}

/** Rule `denylist#<line>`: a local denylist pattern matches the path or a line. */
export function findDenylistHits(
  path: string,
  text: string | undefined,
  denylist: readonly DenylistPattern[],
): Finding[] {
  const findings: Finding[] = [];
  const lines = text === undefined ? [] : text.split('\n');
  for (const { line, pattern } of denylist) {
    const rule = `denylist#${String(line)}`;
    if (pattern.test(path)) findings.push({ path, line: 0, rule });
    lines.forEach((content, index) => {
      if (pattern.test(content)) findings.push({ path, line: index + 1, rule });
    });
  }
  return findings;
}

/**
 * Applies every rule to one file. Binary or unreadable files are checked by
 * name only; private-key rules do not apply to the vectors under test/vectors/.
 */
export function scanFile(
  path: string,
  content: Buffer | undefined,
  denylist: readonly DenylistPattern[],
): Finding[] {
  const text = content === undefined || isBinary(content) ? undefined : content.toString('utf8');
  const findings = [...findForbiddenFile(path), ...findDenylistHits(path, text, denylist)];
  if (text !== undefined) {
    findings.push(...findUrlHostViolations(path, text), ...findNpmrcCredentials(path, text));
    if (!isVectorPath(path)) findings.push(...findPrivateKeyMaterial(path, text));
  }
  return findings.sort((a, b) => a.line - b.line);
}

/** `path:line: rule`, or `path: rule` for findings about the path itself. */
export function formatFinding({ path, line, rule }: Finding): string {
  return line === 0 ? `${path}: ${rule}` : `${path}:${String(line)}: ${rule}`;
}
