import { isIP } from 'node:net';

export type IpFamily = 'ipv4' | 'ipv6';

/** A target reduced to one of the three shapes a scan or a scope rule can name. */
export type ParsedTarget =
  | { readonly kind: 'hostname'; readonly hostname: string }
  | { readonly kind: 'ip'; readonly address: string; readonly family: IpFamily }
  | {
      readonly kind: 'cidr';
      readonly address: string;
      readonly family: IpFamily;
      readonly prefix: number;
    };

export type TargetKind = ParsedTarget['kind'];

export const HOSTNAME_ONLY: readonly TargetKind[] = ['hostname'];
export const HOST_OR_IP: readonly TargetKind[] = ['hostname', 'ip'];
export const HOST_IP_OR_CIDR: readonly TargetKind[] = ['hostname', 'ip', 'cidr'];

const MAX_HOSTNAME_LENGTH = 253;
const MAX_PREFIX: Record<IpFamily, number> = { ipv4: 32, ipv6: 128 };

// Labels of letters, digits and '_', with '-' only inside a label: no
// whitespace, no shell metacharacters and no leading '-' that a program's
// option parser would read as a flag.
const HOSTNAME =
  /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$/;
const HAS_LETTER = /[a-z]/;
const HEX_NUMBER = /^0x[0-9a-f]*$/;
const PREFIX_DIGITS = /^\d{1,3}$/;

const KIND_LABELS: Record<TargetKind, string> = {
  hostname: 'a hostname',
  ip: 'an IP address',
  cidr: 'a CIDR range'
};

/** The family of a plain IP address. IPv6 zone IDs (`fe80::1%eth0`) are refused. */
export function ipFamily(address: string): IpFamily | null {
  if (address.includes('%')) return null;
  const version = isIP(address);
  if (version === 4) return 'ipv4';
  if (version === 6) return 'ipv6';
  return null;
}

export function maxPrefix(family: IpFamily): number {
  return MAX_PREFIX[family];
}

/**
 * Parse a hostname, compared case-insensitively and without a trailing dot.
 *
 * The last label must contain a letter and may not be a hex number: no
 * top-level domain looks like that, while tools read such names as
 * addresses or ranges (`1.2.3` and `2130706433` as IPs with ping,
 * `10.0.0.1-5` as a range with nmap, `0x7f000001` as 127.0.0.1).
 */
export function parseHostname(value: string): ParsedTarget | null {
  const hostname = (value.endsWith('.') ? value.slice(0, -1) : value).toLowerCase();
  if (hostname.length === 0 || hostname.length > MAX_HOSTNAME_LENGTH) return null;
  if (!HOSTNAME.test(hostname)) return null;

  const lastLabel = hostname.slice(hostname.lastIndexOf('.') + 1);
  if (!HAS_LETTER.test(lastLabel) || HEX_NUMBER.test(lastLabel)) return null;

  return { kind: 'hostname', hostname };
}

function parseCidr(value: string): ParsedTarget | null {
  const parts = value.split('/');
  if (parts.length !== 2) return null;

  const [address, prefixText] = parts;
  const family = ipFamily(address);
  if (!family || !PREFIX_DIGITS.test(prefixText)) return null;

  const prefix = Number(prefixText);
  if (prefix > maxPrefix(family)) return null;

  return { kind: 'cidr', address: address.toLowerCase(), family, prefix };
}

/**
 * Parse a scan target: a hostname, an IP address or a CIDR range.
 *
 * Anything else, including surrounding whitespace, returns null. An IPv6
 * address may come in URL brackets (`[::1]`), as `URL.hostname` gives it.
 */
export function parseTarget(raw: string): ParsedTarget | null {
  if (raw.includes('/')) return parseCidr(raw);

  const isBracketed = raw.startsWith('[') && raw.endsWith(']');
  const address = isBracketed ? raw.slice(1, -1) : raw;
  const family = ipFamily(address);
  if (family) return { kind: 'ip', address: address.toLowerCase(), family };
  if (isBracketed) return null;

  return parseHostname(raw);
}

/** The canonical text of a parsed target, safe to pass as one argv entry. */
export function formatTarget(target: ParsedTarget): string {
  switch (target.kind) {
    case 'hostname':
      return target.hostname;
    case 'ip':
      return target.address;
    case 'cidr':
      return `${target.address}/${target.prefix}`;
  }
}

export type CommandTarget =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly error: string };

/**
 * Check a caller's target before it reaches a command line.
 *
 * On success `value` is the canonical form: pass that to the executor, not
 * the raw input, so what runs is exactly what was checked. The error names
 * the field as `label` and never repeats the input.
 */
export function toCommandTarget(
  raw: string,
  allowed: readonly TargetKind[],
  label = 'target'
): CommandTarget {
  const parsed = parseTarget(raw);
  if (parsed && allowed.includes(parsed.kind)) {
    return { ok: true, value: formatTarget(parsed) };
  }
  const expected = allowed.map(kind => KIND_LABELS[kind]).join(' or ');
  return { ok: false, error: `Invalid ${label}: expected ${expected}` };
}
