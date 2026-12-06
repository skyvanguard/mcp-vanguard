/**
 * Extract the hostname from a URL for scope checks and reporting.
 *
 * The hostname is exactly the one a request to `url` goes to. When the input
 * is not a URL (a bare host, or something malformed) it is returned
 * unchanged, and the scope check parses it strictly. Do not rewrite the input
 * before parsing it: swapping `FUZZ` for `test` checked `myFUZZ.com` as
 * `mytest.com` while the tool contacted `myfuzz.com`. Nor search the text for
 * a host: `evil.test/?u=https://in-scope.test` would be checked as
 * `in-scope.test` while the tool contacts `evil.test`.
 */
export function extractHost(url: string): string {
  try {
    const parsed = new URL(url);
    // `example.com:8080` parses with `example.com:` as its scheme and no
    // host; keep the input so a refusal names what the caller sent.
    return parsed.hostname || url;
  } catch {
    return url;
  }
}

export interface HttpUrl {
  /** The normalized URL: pass this to a program, so it fetches what was checked. */
  href: string;
  /** The host the request goes to, for the scope check. */
  host: string;
}

/**
 * Parse an absolute http(s) URL, for tools that hand a URL to a program.
 * Anything else, including a scheme-less `example.com/path`, returns null.
 */
export function parseHttpUrl(raw: string): HttpUrl | null {
  try {
    const url = new URL(raw);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    return { href: url.href, host: url.hostname };
  } catch {
    return null;
  }
}
