import { z } from 'zod';
import { isInScope, getConfig } from '../../config.js';
import { executeWSL, checkWSLCommandExists } from '../../executor/wsl.js';
import { executeWindows, checkCommandExists } from '../../executor/windows.js';
import { toCommandTarget, HOST_OR_IP, HOSTNAME_ONLY } from '../../utils/target.js';

export const dnsZoneTransferSchema = z.object({
  domain: z.string().describe('Target domain to attempt zone transfer'),
  nameserver: z.string().optional().describe('Specific nameserver to query (auto-detected if empty)'),
  timeout: z.number().default(30000).describe('Timeout in milliseconds')
});

export type DnsZoneTransferInput = z.infer<typeof dnsZoneTransferSchema>;

interface ZoneRecord {
  name: string;
  ttl?: number;
  class: string;
  type: string;
  data: string;
}

export async function dnsZoneTransfer(input: DnsZoneTransferInput): Promise<{
  success: boolean;
  domain: string;
  transferSucceeded: boolean;
  records: ZoneRecord[];
  nameserversTested: string[];
  error?: string;
}> {
  const { domain, nameserver, timeout } = input;
  const failure = (error: string) => ({
    success: false,
    domain,
    transferSucceeded: false,
    records: [],
    nameserversTested: [],
    error
  });

  const checkedDomain = toCommandTarget(domain, HOSTNAME_ONLY, 'domain');
  if (!checkedDomain.ok) {
    return failure(checkedDomain.error);
  }
  const commandDomain = checkedDomain.value;

  if (!isInScope(commandDomain)) {
    return failure(`Domain ${domain} is not in scope. Use vanguard_set_scope first.`);
  }

  // The nameserver is checked as a hostname or IP but not against the scope:
  // a domain's nameservers are usually run by a DNS provider, not the target.
  let nameservers: string[];
  if (nameserver) {
    const checkedNs = toCommandTarget(nameserver, HOST_OR_IP, 'nameserver');
    if (!checkedNs.ok) {
      return failure(checkedNs.error);
    }
    nameservers = [checkedNs.value];
  } else {
    nameservers = await getNS(commandDomain, timeout);
  }

  if (nameservers.length === 0) {
    return {
      success: false,
      domain,
      transferSucceeded: false,
      records: [],
      nameserversTested: [],
      error: 'Could not find nameservers for domain'
    };
  }

  const config = getConfig();

  for (const ns of nameservers) {
    // Try dig in WSL
    if (config.wslEnabled) {
      const digAvailable = await checkWSLCommandExists('dig');
      if (digAvailable) {
        const result = await executeWSL('dig', ['AXFR', commandDomain, `@${ns}`], { timeout });
        if (result.stdout && !result.stdout.includes('Transfer failed') && !result.stdout.includes('; Transfer failed')) {
          const records = parseDigAxfr(result.stdout);
          if (records.length > 0) {
            return { success: true, domain, transferSucceeded: true, records, nameserversTested: nameservers };
          }
        }
      }
    }

    // Try nslookup on Windows (limited AXFR support)
    const nslookupAvailable = await checkCommandExists('nslookup');
    if (nslookupAvailable) {
      const result = await executeWindows('nslookup', ['-type=AXFR', commandDomain, ns], { timeout });
      if (result.stdout && !result.stdout.includes('refused')) {
        const records = parseNslookupAxfr(result.stdout);
        if (records.length > 0) {
          return { success: true, domain, transferSucceeded: true, records, nameserversTested: nameservers };
        }
      }
    }
  }

  return {
    success: true,
    domain,
    transferSucceeded: false,
    records: [],
    nameserversTested: nameservers,
    error: 'Zone transfer denied by all nameservers (this is expected for properly configured DNS)'
  };
}

async function getNS(domain: string, timeout: number): Promise<string[]> {
  try {
    const url = `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=NS`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);

    const response = await fetch(url, {
      headers: { 'User-Agent': 'mcp-vanguard/2.0' },
      signal: controller.signal
    });
    clearTimeout(timer);

    if (!response.ok) return [];

    const data = await response.json() as {
      Status: number;
      Answer?: Array<{ data: string }>;
    };

    // NS records come from the target's own DNS: keep only well-formed names,
    // since each one becomes a command-line argument.
    return (data.Answer || []).flatMap(answer => {
      const checked = toCommandTarget(answer.data, HOST_OR_IP);
      return checked.ok ? [checked.value] : [];
    });
  } catch {
    return [];
  }
}

function parseDigAxfr(output: string): ZoneRecord[] {
  const records: ZoneRecord[] = [];
  const lines = output.split('\n');

  for (const line of lines) {
    if (line.startsWith(';') || line.trim() === '') continue;
    const match = line.match(/^(\S+)\s+(\d+)?\s*(IN|CH|HS)\s+(\S+)\s+(.+)$/);
    if (match) {
      records.push({
        name: match[1],
        ttl: match[2] ? parseInt(match[2], 10) : undefined,
        class: match[3],
        type: match[4],
        data: match[5].trim()
      });
    }
  }

  return records;
}

function parseNslookupAxfr(output: string): ZoneRecord[] {
  const records: ZoneRecord[] = [];
  const lines = output.split('\n');

  for (const line of lines) {
    const match = line.match(/(\S+)\s+(?:internet\s+address|MX|NS|TXT|CNAME|AAAA|SOA)\s*=?\s*(.+)/i);
    if (match) {
      records.push({
        name: match[1],
        class: 'IN',
        type: 'A',
        data: match[2].trim()
      });
    }
  }

  return records;
}
