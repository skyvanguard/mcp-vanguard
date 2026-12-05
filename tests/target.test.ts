import { describe, it, expect, afterEach } from 'vitest';
import {
  parseTarget,
  toCommandTarget,
  HOST_OR_IP,
  HOST_IP_OR_CIDR
} from '../src/utils/target.js';
import { findScopeMatch, parseScopeEntry } from '../src/utils/scope-match.js';
import { getScope, setScope } from '../src/config.js';
import { setScopeTargets } from '../src/tools/utils/scope.js';
import { scopeManager } from '../src/tools/analysis/scope-manager.js';

// Strings that would run a command or set a flag if they reached a shell or
// a program's option parser.
const HOSTILE_TARGETS = [
  'example.com & calc',
  'x & calc & .example.com',
  'x | whoami',
  'a;id',
  '$(id)',
  '`id`.example.com',
  '-oN C:\\Users\\Public\\x.txt',
  '-iL/etc/passwd',
  '--script=evil',
  'example.com\ncalc',
  ' example.com',
  'example.com ',
  '%COMSPEC%',
  'x & calc 10.0.0.0/24',
  '10.0.0.0/24 & calc',
  ''
];

describe('parseTarget', () => {
  it('parses hostnames, case-insensitively and without a trailing dot', () => {
    expect(parseTarget('Sub.Example.COM.')).toEqual({ kind: 'hostname', hostname: 'sub.example.com' });
    expect(parseTarget('localhost')).toEqual({ kind: 'hostname', hostname: 'localhost' });
    expect(parseTarget('_dmarc.example.com')).toEqual({ kind: 'hostname', hostname: '_dmarc.example.com' });
  });

  it('parses IPv4 and IPv6 addresses, with or without URL brackets', () => {
    expect(parseTarget('10.0.0.1')).toEqual({ kind: 'ip', address: '10.0.0.1', family: 'ipv4' });
    expect(parseTarget('2001:DB8::1')).toEqual({ kind: 'ip', address: '2001:db8::1', family: 'ipv6' });
    expect(parseTarget('[::1]')).toEqual({ kind: 'ip', address: '::1', family: 'ipv6' });
  });

  it('parses CIDR ranges and refuses out-of-range prefixes', () => {
    expect(parseTarget('192.168.1.0/24')).toEqual({ kind: 'cidr', address: '192.168.1.0', family: 'ipv4', prefix: 24 });
    expect(parseTarget('2001:db8::/32')).toEqual({ kind: 'cidr', address: '2001:db8::', family: 'ipv6', prefix: 32 });
    expect(parseTarget('10.0.0.0/33')).toBeNull();
    expect(parseTarget('2001:db8::/129')).toBeNull();
    expect(parseTarget('10.0.0.0/')).toBeNull();
    expect(parseTarget('10.0.0.0/24/8')).toBeNull();
    expect(parseTarget('example.com/24')).toBeNull();
  });

  it.each(HOSTILE_TARGETS)('refuses %j', (raw) => {
    expect(parseTarget(raw)).toBeNull();
  });

  it('refuses names a tool would read as an address or range, and malformed names', () => {
    expect(parseTarget('1.2.3')).toBeNull();
    expect(parseTarget('2130706433')).toBeNull();
    expect(parseTarget('999.1.1.1')).toBeNull();
    expect(parseTarget('10.0.0.1-5')).toBeNull();
    expect(parseTarget('0-255.0-255.0-255.0-255')).toBeNull();
    expect(parseTarget('0x7f000001')).toBeNull();
    expect(parseTarget('0x7f.0x1')).toBeNull();
    expect(parseTarget('1.2.3.0x7f')).toBeNull();
    expect(parseTarget('010.0.0.1')).toBeNull();
    expect(parseTarget('a..b')).toBeNull();
    expect(parseTarget('-example.com')).toBeNull();
    expect(parseTarget('example-.com')).toBeNull();
    expect(parseTarget('*.example.com')).toBeNull();
    expect(parseTarget(`${'a'.repeat(64)}.com`)).toBeNull();
    expect(parseTarget('[example.com]')).toBeNull();
    expect(parseTarget('fe80::1%eth0')).toBeNull();
  });
});

describe('toCommandTarget', () => {
  it('returns the canonical form to pass to the executor', () => {
    expect(toCommandTarget('Example.COM.', HOST_OR_IP)).toEqual({ ok: true, value: 'example.com' });
    expect(toCommandTarget('[::1]', HOST_OR_IP)).toEqual({ ok: true, value: '::1' });
    expect(toCommandTarget('10.0.0.0/8', HOST_IP_OR_CIDR)).toEqual({ ok: true, value: '10.0.0.0/8' });
  });

  it('refuses a kind the tool does not allow, naming the field but not the input', () => {
    const result = toCommandTarget('10.0.0.0/8', HOST_OR_IP, 'nameserver');
    expect(result).toEqual({ ok: false, error: 'Invalid nameserver: expected a hostname or an IP address' });
  });

  it.each(HOSTILE_TARGETS)('refuses %j without echoing it', (raw) => {
    const result = toCommandTarget(raw, HOST_IP_OR_CIDR);
    expect(result.ok).toBe(false);
    if (!result.ok && raw.trim() !== '') {
      expect(result.error).not.toContain(raw.trim());
    }
  });
});

describe('findScopeMatch', () => {
  it('matches a domain and its subdomains, and wildcards', () => {
    expect(findScopeMatch('example.com', ['example.com'])).toBe('example.com');
    expect(findScopeMatch('a.b.example.com', ['example.com'])).toBe('example.com');
    expect(findScopeMatch('example.com', ['*.example.com'])).toBe('*.example.com');
    expect(findScopeMatch('api.example.com', ['*.Example.COM'])).toBe('*.Example.COM');
    expect(findScopeMatch('notexample.com', ['example.com'])).toBeUndefined();
    expect(findScopeMatch('example.com.evil.test', ['example.com'])).toBeUndefined();
  });

  it('matches IP rules exactly and CIDR rules by containment', () => {
    expect(findScopeMatch('10.0.0.5', ['10.0.0.5'])).toBe('10.0.0.5');
    expect(findScopeMatch('10.0.0.6', ['10.0.0.5'])).toBeUndefined();
    expect(findScopeMatch('10.0.0.200', ['10.0.0.0/24'])).toBe('10.0.0.0/24');
    expect(findScopeMatch('10.0.1.1', ['10.0.0.0/24'])).toBeUndefined();
    expect(findScopeMatch('10.0.0.128/25', ['10.0.0.0/24'])).toBe('10.0.0.0/24');
    expect(findScopeMatch('10.0.0.0/16', ['10.0.0.0/24'])).toBeUndefined();
    expect(findScopeMatch('10.0.0.0/24', ['10.0.0.1'])).toBeUndefined();
    expect(findScopeMatch('10.0.0.9', ['10.0.0.5/24'])).toBe('10.0.0.5/24');
    expect(findScopeMatch('2001:db8::abcd', ['2001:db8::/32'])).toBe('2001:db8::/32');
    expect(findScopeMatch('[2001:0db8:0:0:0:0:0:1]', ['2001:db8::1'])).toBe('2001:db8::1');
  });

  it('never mixes hostnames with IP rules or address families', () => {
    expect(findScopeMatch('10.0.0.1', ['example.com'])).toBeUndefined();
    expect(findScopeMatch('example.com', ['10.0.0.0/8'])).toBeUndefined();
    expect(findScopeMatch('::ffff:10.0.0.1', ['10.0.0.0/8'])).toBeUndefined();
  });

  // Regression for the scope bypasses in the private report: a string ending
  // in `.<scope>` or containing a CIDR rule used to pass the check.
  it('rejects shell strings that only end in or contain a scope rule', () => {
    expect(findScopeMatch('x & calc & .example.com', ['example.com'])).toBeUndefined();
    expect(findScopeMatch('$(id).example.com', ['*.example.com'])).toBeUndefined();
    expect(findScopeMatch('x & calc 10.0.0.0/24', ['10.0.0.0/24'])).toBeUndefined();
    expect(findScopeMatch('10.0.0.0/24 & calc', ['10.0.0.0/24'])).toBeUndefined();
  });

  it('ignores scope rules it cannot parse', () => {
    expect(parseScopeEntry('https://example.com/app')).toBeNull();
    expect(parseScopeEntry('*.')).toBeNull();
    expect(findScopeMatch('example.com', ['https://example.com/app', '*.'])).toBeUndefined();
  });
});

describe('scope tools report rules they cannot use', () => {
  afterEach(() => {
    setScope([]);
  });

  it('vanguard_set_scope keeps valid rules and returns the ignored ones', () => {
    const result = setScopeTargets({ targets: ['Example.com', 'https://example.com/app', 'example.com:443'], append: false });

    expect(result.scope).toEqual(['example.com']);
    expect(result.ignored).toEqual(['https://example.com/app', 'example.com:443']);
    expect(result.message).toContain('Ignored 2 entries');
    expect(getScope()).toEqual(['example.com']);
  });

  // Clearing the scope instead would let passive tools reach any target.
  it('vanguard_set_scope keeps the current scope when no rule is valid', () => {
    setScope(['example.com']);

    const result = setScopeTargets({ targets: ['https://example.com'], append: false });

    expect(result.success).toBe(false);
    expect(result.scope).toEqual(['example.com']);
    expect(result.message).toContain('Ignored 1 entry that is not');
    expect(getScope()).toEqual(['example.com']);
  });

  it('vanguard_set_scope stores rules trimmed, lowercased and once', () => {
    const result = setScopeTargets({ targets: [' Example.COM', 'example.com'], append: false });

    expect(result.scope).toEqual(['example.com']);
  });

  it('vanguard_scope_manager drops invalid rules and explains an empty scope', async () => {
    const set = await scopeManager({ action: 'set', targets: ['10.0.0.0/24', 'x & calc'] });
    expect(set.scope).toEqual(['10.0.0.0/24']);
    expect(set.result).toContain('x & calc');

    const allInvalid = await scopeManager({ action: 'add', targets: ['https://example.com'] });
    expect(allInvalid.success).toBe(false);
    expect(getScope()).toEqual(['10.0.0.0/24']);

    const removed = await scopeManager({ action: 'remove', targets: [' 10.0.0.0/24 '] });
    expect(removed.scope).toEqual([]);

    const check = await scopeManager({ action: 'check', check: 'example.com' });
    expect(check.result).toContain('active tools are disabled');
  });
});
