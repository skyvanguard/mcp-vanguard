import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { fakeChild, type SpawnFn } from './helpers/fake-child.js';

// Every subprocess goes through this mock: a target that fails validation
// must never reach it.
const spawnMock = vi.hoisted(() => vi.fn<SpawnFn>());
vi.mock('child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('child_process')>()),
  spawn: spawnMock
}));

// Every program is "on PATH", so tools take the Windows path on any machine.
vi.mock('../src/executor/command-path.js', async () => {
  const { fakeExecutablePath } = await import('./helpers/fake-path.js');
  return { resolveWindowsCommand: async (command: string) => fakeExecutablePath(command) };
});
vi.mock('../src/executor/work-dir.js', async (importOriginal) => {
  const { fakeWithWorkDirectory } = await import('./helpers/fake-path.js');
  return { ...(await importOriginal<typeof import('../src/executor/work-dir.js')>()), withWorkDirectory: fakeWithWorkDirectory };
});

import { fakeExecutablePath } from './helpers/fake-path.js';
import { setScope } from '../src/config.js';
import { traceroute, tracerouteSchema } from '../src/tools/network/traceroute.js';
import { pingSweep, pingSweepSchema } from '../src/tools/network/ping-sweep.js';
import { serviceDetect, serviceDetectSchema } from '../src/tools/network/service-detect.js';
import { osDetect, osDetectSchema } from '../src/tools/network/os-detect.js';
import { portScan, portScanSchema } from '../src/tools/recon/port-scan.js';
import { dnsZoneTransfer, dnsZoneTransferSchema } from '../src/tools/network/dns-zone-transfer.js';
import { nucleiScan, nucleiSchema } from '../src/tools/web/nuclei.js';

type ToolResult = { success: boolean; error?: string };

const tools: Array<{ name: string; run: (target: string) => Promise<ToolResult> }> = [
  { name: 'traceroute', run: target => traceroute(tracerouteSchema.parse({ target })) },
  { name: 'ping_sweep', run: target => pingSweep(pingSweepSchema.parse({ target })) },
  { name: 'service_detect', run: target => serviceDetect(serviceDetectSchema.parse({ target })) },
  { name: 'os_detect', run: target => osDetect(osDetectSchema.parse({ target })) },
  { name: 'port_scan', run: target => portScan(portScanSchema.parse({ target })) },
  { name: 'dns_zone_transfer', run: domain => dnsZoneTransfer(dnsZoneTransferSchema.parse({ domain })) }
];

// From the private report, plus option injection that needs no shell at all.
const HOSTILE = ['x & calc & .example.com', '$(id).example.com', '-iL/etc/passwd', 'example.com | whoami'];

/** Every argument any spawn received, flattened. */
const spawnedArgs = (): string[] => spawnMock.mock.calls.flatMap(([, args]) => [...args]);

describe('tools that build command lines validate the target first', () => {
  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockImplementation(() => fakeChild());
    setScope(['example.com', '10.0.0.0/24']);
  });

  afterEach(() => {
    setScope([]);
    vi.restoreAllMocks();
  });

  for (const { name, run } of tools) {
    it.each(HOSTILE)(`${name} refuses %j without spawning anything`, async (target) => {
      const result = await run(target);

      expect(result.success).toBe(false);
      expect(result.error).toMatch(/^Invalid (target|domain)/);
      expect(spawnMock).not.toHaveBeenCalled();
    });
  }

  it('nuclei refuses a target that smuggles a second URL after a comma', async () => {
    const result = await nucleiScan(nucleiSchema.parse({ target: 'https://example.com/?a,http://evil.test' }));

    expect(result.success).toBe(false);
    expect(result.error).toContain('without commas or spaces');
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('nuclei refuses a scheme-less target that only mentions an in-scope URL', async () => {
    const result = await nucleiScan(nucleiSchema.parse({ target: 'evil.test/?u=https://example.com' }));

    expect(result.success).toBe(false);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('nuclei refuses a comma that only appears once the URL is decoded', async () => {
    const result = await nucleiScan(nucleiSchema.parse({ target: 'http://example.com%2Cevil.test/' }));

    expect(result.success).toBe(false);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('nuclei receives the normalized URL whose host was checked', async () => {
    await nucleiScan(nucleiSchema.parse({ target: 'HTTPS://Example.com' }));

    const nuclei = spawnMock.mock.calls.find(([command]) => command === fakeExecutablePath('nuclei'));
    expect(nuclei?.[1].slice(0, 2)).toEqual(['-target', 'https://example.com/']);
  });

  it('passes the canonical target, not the raw input, to the command', async () => {
    await traceroute(tracerouteSchema.parse({ target: 'Example.COM.' }));

    const tracert = spawnMock.mock.calls.find(([command]) => command === fakeExecutablePath('tracert'));
    expect(tracert?.[1].at(-1)).toBe('example.com');
  });

  it('dns_zone_transfer refuses a hostile nameserver without spawning anything', async () => {
    const result = await dnsZoneTransfer(dnsZoneTransferSchema.parse({
      domain: 'example.com',
      nameserver: 'ns1.example.com & calc'
    }));

    expect(result.success).toBe(false);
    expect(result.error).toBe('Invalid nameserver: expected a hostname or an IP address');
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('dns_zone_transfer drops malformed nameservers that the target\'s DNS returns', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({
      Status: 0,
      Answer: [{ data: 'ns1.example.net.' }, { data: '-f/etc/passwd.' }, { data: '$(id).evil.test.' }]
    })));

    const result = await dnsZoneTransfer(dnsZoneTransferSchema.parse({ domain: 'example.com' }));

    expect(result.nameserversTested).toEqual(['ns1.example.net']);
    expect(spawnedArgs()).not.toContain('-f/etc/passwd');
    expect(spawnedArgs().some(arg => arg.includes('$(id)'))).toBe(false);
  });
});
