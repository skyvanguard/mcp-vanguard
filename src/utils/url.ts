/**
 * Extract the hostname from a URL for scope checks and reporting.
 *
 * Tolerates the ffuf `FUZZ` placeholder by swapping it for a dummy token so
 * the URL stays parseable. When the input is not a URL (a bare host, or
 * something malformed) it is returned unchanged, and the scope check parses
 * it strictly: there is deliberately no regex search for a host inside the
 * text, since `evil.test/?u=https://in-scope.test` would then be checked as
 * `in-scope.test` while the tool contacts `evil.test`.
 */
export function extractHost(url: string): string {
  try {
    const parsed = new URL(url.replace('FUZZ', 'test'));
    // `example.com:8080` parses with `example.com:` as its scheme and no
    // host; keep the input so a refusal names what the caller sent.
    return parsed.hostname || url;
  } catch {
    return url;
  }
}
