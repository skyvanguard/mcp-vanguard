import { z } from 'zod';
import { isInScope, getConfig } from '../../config.js';
import { executeWSL, checkWSLCommandExists } from '../../executor/wsl.js';
import { toCommandTarget, HOST_OR_IP } from '../../utils/target.js';

export const ldapEnumSchema = z.object({
  target: z.string().describe('Target LDAP server IP or hostname'),
  port: z.number().int().min(1).max(65535).default(389)
    .describe('LDAP port: 389, or 636 or 3269 (Global Catalog) for LDAPS. LDAPS needs a certificate the WSL distro trusts.'),
  baseDn: z.string().default('').describe('Base DN for search (auto-detected if empty). The bind is always anonymous.'),
  timeout: z.number().default(60000).describe('Timeout in milliseconds')
});

export type LdapEnumInput = z.infer<typeof ldapEnumSchema>;

// LDAPS, and the Global Catalog over TLS.
const LDAPS_PORTS: ReadonlySet<number> = new Set([636, 3269]);

interface LdapEntry {
  dn: string;
  attributes: Record<string, string[]>;
}

export async function ldapEnum(input: LdapEnumInput): Promise<{
  success: boolean;
  target: string;
  baseDn: string;
  entries: LdapEntry[];
  namingContexts?: string[];
  error?: string;
}> {
  const { target, port, baseDn, timeout } = input;

  const checked = toCommandTarget(target, HOST_OR_IP);
  if (!checked.ok) {
    return { success: false, target, baseDn, entries: [], error: checked.error };
  }
  const serverUrl = ldapServerUrl(checked.value, port);

  if (baseDn && !isBaseDn(baseDn)) {
    return { success: false, target, baseDn, entries: [], error: 'Invalid baseDn: expected a DN such as dc=example,dc=com' };
  }

  if (!isInScope(checked.value)) {
    return {
      success: false,
      target,
      baseDn,
      entries: [],
      error: `Target ${target} is not in scope. Use vanguard_set_scope first.`
    };
  }

  const config = getConfig();
  if (!config.wslEnabled) {
    return { success: false, target, baseDn, entries: [], error: 'WSL required for LDAP enumeration' };
  }

  const ldapAvailable = await checkWSLCommandExists('ldapsearch');
  if (!ldapAvailable) {
    return { success: false, target, baseDn, entries: [], error: 'ldapsearch not found in WSL. Install: apt install ldap-utils' };
  }

  // If no baseDn, try to get naming contexts
  let effectiveBaseDn = baseDn;
  let namingContexts: string[] | undefined;

  if (!effectiveBaseDn) {
    const rootResult = await executeWSL('ldapsearch', [
      '-x', '-H', serverUrl, '-s', 'base', '-b', '',
      'namingContexts'
    ], { timeout });

    if (rootResult.stdout) {
      // The server reports these, so they are checked like a caller's baseDn.
      namingContexts = extractValues(rootResult.stdout, 'namingContexts').filter(isBaseDn);
      if (namingContexts.length > 0) {
        effectiveBaseDn = namingContexts[0];
      }
    }
  }

  if (!effectiveBaseDn) {
    return {
      success: false,
      target,
      baseDn: '',
      entries: [],
      namingContexts,
      error: 'Could not determine base DN. Provide baseDn parameter.'
    };
  }

  const args = [
    '-x', '-H', serverUrl,
    '-b', effectiveBaseDn,
    '-s', 'sub',
    '(objectClass=*)'
  ];

  const result = await executeWSL('ldapsearch', args, { timeout });

  if (!result.success && !result.stdout) {
    return { success: false, target, baseDn: effectiveBaseDn, entries: [], error: result.stderr || 'LDAP search failed' };
  }

  return {
    success: true,
    target,
    baseDn: effectiveBaseDn,
    entries: parseLdifOutput(result.stdout),
    namingContexts
  };
}

/** ldaps:// on an LDAPS port, ldap:// otherwise; an IPv6 address in brackets. */
function ldapServerUrl(host: string, port: number): string {
  const scheme = LDAPS_PORTS.has(port) ? 'ldaps' : 'ldap';
  const hostPart = host.includes(':') ? `[${host}]` : host;
  return `${scheme}://${hostPart}:${port}`;
}

/**
 * Whether `dn` can go to ldapsearch's -b: one line, not starting with `-`.
 * ldapsearch takes the next argument as the value of -b in any case; this
 * keeps an option-like value from reaching it at all.
 */
function isBaseDn(dn: string): boolean {
  return !dn.startsWith('-') && !/[\x00-\x1f]/.test(dn);
}

/** The values of `attribute` in LDIF; a `name:: <base64>` value is decoded. */
function extractValues(ldif: string, attribute: string): string[] {
  const pattern = new RegExp(`^${attribute}:(:?)\\s*(.+)$`, 'gm');
  return [...ldif.matchAll(pattern)].map(([, base64, value]) =>
    base64 ? Buffer.from(value.trim(), 'base64').toString('utf8') : value.trim()
  );
}

function parseLdifOutput(output: string): LdapEntry[] {
  const entries: LdapEntry[] = [];
  const blocks = output.split(/\n\n+/);

  for (const block of blocks) {
    const lines = block.split('\n');
    let dn = '';
    const attributes: Record<string, string[]> = {};

    for (const line of lines) {
      if (line.startsWith('#') || line.trim() === '') continue;

      const match = line.match(/^(\w[\w;-]*):\s*(.*)$/);
      if (match) {
        const [, attr, value] = match;
        if (attr === 'dn') {
          dn = value;
        } else {
          if (!attributes[attr]) attributes[attr] = [];
          attributes[attr].push(value);
        }
      }
    }

    if (dn) {
      entries.push({ dn, attributes });
    }
  }

  return entries;
}
