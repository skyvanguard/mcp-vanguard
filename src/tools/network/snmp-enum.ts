import { z } from 'zod';
import { isInScope, getConfig } from '../../config.js';
import { executeWSL, checkWSLCommandExists } from '../../executor/wsl.js';
import { toCommandTarget, HOST_OR_IP } from '../../utils/target.js';

export const snmpEnumSchema = z.object({
  target: z.string().describe('Target IP or hostname'),
  community: z.string().default('public').describe('SNMP community string'),
  version: z.enum(['1', '2c']).default('2c').describe('SNMP version'),
  oid: z.string().default('1.3.6.1.2.1').describe('OID to walk (default: system MIB)'),
  timeout: z.number().default(60000).describe('Timeout in milliseconds')
});

export type SnmpEnumInput = z.infer<typeof snmpEnumSchema>;

// A numeric OID (1.3.6.1.2.1, .1.3.6) or a MIB name (system, SNMPv2-MIB::sysDescr.0).
// snmpwalk reads it as a positional argument, so it may not start with `-`.
const OID = /^[A-Za-z0-9.][A-Za-z0-9.:_-]*$/;

interface SnmpEntry {
  oid: string;
  type: string;
  value: string;
}

export async function snmpEnum(input: SnmpEnumInput): Promise<{
  success: boolean;
  target: string;
  entries: SnmpEntry[];
  error?: string;
}> {
  const { target, community, version, oid, timeout } = input;

  const checked = toCommandTarget(target, HOST_OR_IP);
  if (!checked.ok) {
    return { success: false, target, entries: [], error: checked.error };
  }
  const host = checked.value;

  if (!OID.test(oid)) {
    return { success: false, target, entries: [], error: 'Invalid oid: expected a numeric OID or a MIB name (e.g., 1.3.6.1.2.1 or system)' };
  }

  if (!isInScope(host)) {
    return {
      success: false,
      target,
      entries: [],
      error: `Target ${target} is not in scope. Use vanguard_set_scope first.`
    };
  }

  const config = getConfig();
  if (!config.wslEnabled) {
    return { success: false, target, entries: [], error: 'WSL is required for SNMP enumeration' };
  }

  const snmpAvailable = await checkWSLCommandExists('snmpwalk');
  if (!snmpAvailable) {
    return { success: false, target, entries: [], error: 'snmpwalk not found in WSL. Install: apt install snmp' };
  }

  // snmpwalk takes the argument after -c as the community whatever it holds.
  // An IPv6 address needs the udp6 transport, in brackets.
  const agent = host.includes(':') ? `udp6:[${host}]` : host;
  const args = [`-v${version}`, '-c', community, agent, oid];
  const result = await executeWSL('snmpwalk', args, { timeout });

  if (!result.success && !result.stdout) {
    return { success: false, target, entries: [], error: result.stderr || 'SNMP walk failed' };
  }

  return {
    success: true,
    target,
    entries: parseSnmpOutput(result.stdout)
  };
}

function parseSnmpOutput(output: string): SnmpEntry[] {
  const entries: SnmpEntry[] = [];
  const lines = output.split('\n');

  for (const line of lines) {
    const match = line.match(/^(\S+)\s*=\s*(\w+):\s*(.+)$/);
    if (match) {
      entries.push({
        oid: match[1],
        type: match[2],
        value: match[3].trim()
      });
    }
  }

  return entries;
}
