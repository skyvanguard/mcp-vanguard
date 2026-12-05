import { BlockList } from 'node:net';
import {
  maxPrefix,
  parseHostname,
  parseTarget,
  type IpFamily,
  type ParsedTarget
} from './target.js';

/** A scope rule: a target, or `*.domain` for a domain and its subdomains. */
export type ScopeEntry = ParsedTarget | { readonly kind: 'wildcard'; readonly domain: string };

/**
 * Parse one scope rule. Anything that is not a hostname, `*.hostname`, IP
 * address or CIDR range returns null and matches nothing.
 */
export function parseScopeEntry(raw: string): ScopeEntry | null {
  const value = raw.trim();
  if (value.startsWith('*.')) {
    const domain = parseHostname(value.slice(2));
    return domain?.kind === 'hostname' ? { kind: 'wildcard', domain: domain.hostname } : null;
  }
  return parseTarget(value);
}

export interface ScopeRulePartition {
  readonly valid: string[];
  readonly ignored: string[];
}

/**
 * Split rules into those the matcher understands and those it would ignore.
 * Both come back trimmed and lowercased; valid rules without duplicates.
 */
export function partitionScopeRules(rules: readonly string[]): ScopeRulePartition {
  const normalized = rules.map(rule => rule.trim().toLowerCase());
  const valid = [...new Set(normalized.filter(rule => parseScopeEntry(rule) !== null))];
  const ignored = normalized.filter(rule => parseScopeEntry(rule) === null);
  return { valid, ignored };
}

/** The sentence a scope tool adds to its reply when it dropped rules. */
export function describeIgnoredRules(ignored: readonly string[]): string {
  if (ignored.length === 0) return '';
  return ` Ignored ${ignored.length} entr${ignored.length === 1 ? 'y' : 'ies'} that ` +
    `${ignored.length === 1 ? 'is' : 'are'} not a hostname, *.domain, IP address or CIDR range ` +
    `(for a URL, give its host): ${ignored.join(', ')}.`;
}

function isSameOrSubdomain(hostname: string, domain: string): boolean {
  return hostname === domain || hostname.endsWith(`.${domain}`);
}

/** Whether every address `target` names lies inside `address/prefix`. */
function rangeContains(
  address: string,
  family: IpFamily,
  prefix: number,
  target: ParsedTarget
): boolean {
  if (target.kind === 'hostname' || target.family !== family) return false;

  const targetPrefix = target.kind === 'cidr' ? target.prefix : maxPrefix(family);
  if (targetPrefix < prefix) return false;

  const range = new BlockList();
  range.addSubnet(address, prefix, family);
  return range.check(target.address, family);
}

/**
 * Whether `target` is inside one scope rule.
 *
 * A domain rule also covers its subdomains. An IP rule covers that address
 * only; a CIDR rule covers the addresses and smaller ranges inside it.
 * Hostnames never match IP rules and addresses never match domain rules:
 * the scope cannot know what a name resolves to.
 */
export function targetMatchesScopeEntry(target: ParsedTarget, entry: ScopeEntry): boolean {
  switch (entry.kind) {
    case 'wildcard':
      return target.kind === 'hostname' && isSameOrSubdomain(target.hostname, entry.domain);
    case 'hostname':
      return target.kind === 'hostname' && isSameOrSubdomain(target.hostname, entry.hostname);
    case 'ip':
      return rangeContains(entry.address, entry.family, maxPrefix(entry.family), target);
    case 'cidr':
      return rangeContains(entry.address, entry.family, entry.prefix, target);
  }
}

/**
 * The first scope rule that covers `target`, or undefined.
 *
 * A target that is not a hostname, IP address or CIDR range matches no
 * rule, so text such as `x & calc & .example.com` can never be in scope.
 */
export function findScopeMatch(target: string, scope: readonly string[]): string | undefined {
  const parsed = parseTarget(target);
  if (!parsed) return undefined;

  return scope.find(rule => {
    const entry = parseScopeEntry(rule);
    return entry !== null && targetMatchesScopeEntry(parsed, entry);
  });
}
