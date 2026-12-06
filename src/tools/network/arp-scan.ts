import { z } from 'zod';
import { isInScope, getConfig } from '../../config.js';
import { executeWSL, checkWSLCommandExists } from '../../executor/wsl.js';
import { toCommandTarget, type TargetKind } from '../../utils/target.js';

export const arpScanSchema = z.object({
  target: z.string().describe('Target IPv4 address or network range (e.g., "192.168.1.0/24"), or "localnet" for the interface\'s own network (a non-empty scope must then list "localnet"). In WSL 2 with NAT networking only the WSL virtual network is reachable by ARP.'),
  interface: z.string().optional().describe('Network interface to use'),
  timeout: z.number().default(60000).describe('Timeout in milliseconds')
});

export type ArpScanInput = z.infer<typeof arpScanSchema>;

const LOCALNET = 'localnet';
const LOCALNET_OPTION = '--localnet';
const IP_OR_CIDR: readonly TargetKind[] = ['ip', 'cidr'];
// A Linux interface name (at most 15 characters), passed as --interface=<name>.
const INTERFACE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/;

interface ArpEntry {
  ip: string;
  mac: string;
  vendor?: string;
}

export async function arpScan(input: ArpScanInput): Promise<{
  success: boolean;
  target: string;
  hosts: ArpEntry[];
  totalFound: number;
  error?: string;
}> {
  const { target, timeout } = input;
  const iface = input.interface;

  // `localnet` scans the interface's own network; anything else must be an IP or a range.
  let scanArg: string = LOCALNET_OPTION;
  if (target !== LOCALNET) {
    const checked = toCommandTarget(target, IP_OR_CIDR);
    if (!checked.ok) {
      return { success: false, target, hosts: [], totalFound: 0, error: checked.error };
    }
    // ARP is IPv4 only (IPv6 uses neighbor discovery).
    if (checked.value.includes(':')) {
      return { success: false, target, hosts: [], totalFound: 0, error: 'Invalid target: arp-scan takes IPv4 addresses and ranges only' };
    }
    scanArg = checked.value;
  }
  const scopeTarget = target === LOCALNET ? LOCALNET : scanArg;

  if (iface !== undefined && !INTERFACE_NAME.test(iface)) {
    return { success: false, target, hosts: [], totalFound: 0, error: 'Invalid interface: expected a network interface name such as eth0' };
  }

  if (!isInScope(scopeTarget)) {
    return {
      success: false,
      target,
      hosts: [],
      totalFound: 0,
      error: `Target ${target} is not in scope. Use vanguard_set_scope first.`
    };
  }

  const config = getConfig();
  if (!config.wslEnabled) {
    return { success: false, target, hosts: [], totalFound: 0, error: 'WSL required for ARP scan' };
  }

  const arpAvailable = await checkWSLCommandExists('arp-scan');
  if (!arpAvailable) {
    return { success: false, target, hosts: [], totalFound: 0, error: 'arp-scan not found in WSL. Install: apt install arp-scan' };
  }

  const args = iface ? [scanArg, `--interface=${iface}`] : [scanArg];

  const result = await executeWSL('arp-scan', args, { timeout });

  if (!result.success && !result.stdout) {
    return { success: false, target, hosts: [], totalFound: 0, error: result.stderr || 'ARP scan failed' };
  }

  const hosts = parseArpScanOutput(result.stdout);
  return { success: true, target, hosts, totalFound: hosts.length };
}

function parseArpScanOutput(output: string): ArpEntry[] {
  const entries: ArpEntry[] = [];
  const lines = output.split('\n');

  for (const line of lines) {
    const match = line.match(/^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f:]{17})\s*(.*)/i);
    if (match) {
      entries.push({
        ip: match[1],
        mac: match[2],
        vendor: match[3]?.trim() || undefined
      });
    }
  }

  return entries;
}
