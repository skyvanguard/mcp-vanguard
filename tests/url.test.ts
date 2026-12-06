import { describe, it, expect } from 'vitest';
import { extractHost } from '../src/utils/url.js';
import { isInScope, setScope } from '../src/config.js';

describe('extractHost', () => {
  it('extracts hostname from a well-formed URL', () => {
    expect(extractHost('https://example.com/path?q=1')).toBe('example.com');
  });

  it('strips port and path', () => {
    expect(extractHost('http://example.com:8080/a/b')).toBe('example.com');
  });

  it('handles subdomains', () => {
    expect(extractHost('https://api.v2.example.com/')).toBe('api.v2.example.com');
  });

  it('returns the host a request goes to, with FUZZ left as it is', () => {
    expect(extractHost('https://example.com/FUZZ')).toBe('example.com');
    expect(extractHost('https://FUZZ.example.com/')).toBe('fuzz.example.com');
    expect(extractHost('https://myFUZZ.com/')).toBe('myfuzz.com');
    // Not a valid port: returned unchanged, so the scope check refuses it.
    expect(extractHost('https://example.com:FUZZ/')).toBe('https://example.com:FUZZ/');
  });

  // Regression: FUZZ used to be swapped for `test` before parsing, so the
  // scope check saw a different host than the request (reported in GHSA-67j6-cm46-42gc).
  it('checks myFUZZ.com as itself, not as an in-scope mytest.com', () => {
    setScope(['mytest.com']);
    try {
      expect(isInScope(extractHost('https://myFUZZ.com/'))).toBe(false);
      expect(isInScope(extractHost('https://FUZZ.mytest.com/'))).toBe(true);
    } finally {
      setScope([]);
    }
  });

  it('returns the input unchanged when URL() throws', () => {
    // The space makes new URL() throw; the scope check then rejects the whole string.
    expect(extractHost('http://exa mple.com/path')).toBe('http://exa mple.com/path');
  });

  it('returns the input unchanged when nothing can be parsed', () => {
    expect(extractHost('example.com')).toBe('example.com');
  });

  it('returns the input when it parses as a URL with no host', () => {
    // `example.com:` is read as the scheme, so there is no hostname.
    expect(extractHost('example.com:8080')).toBe('example.com:8080');
  });

  // Regression: an unanchored fallback regex used to find a URL anywhere in
  // the text, so the scope check saw the host in the query string.
  it('never takes a host from inside a scheme-less string', () => {
    const input = 'evil.test/?u=https://in-scope.test';
    expect(extractHost(input)).toBe(input);

    setScope(['in-scope.test']);
    try {
      expect(isInScope(extractHost(input))).toBe(false);
    } finally {
      setScope([]);
    }
  });
});
