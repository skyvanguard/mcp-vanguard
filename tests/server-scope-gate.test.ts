import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { fakeChild, type SpawnFn } from './helpers/fake-child.js';

// No test here may start a real program: tools that pass the gate get a
// process that exits at once.
const spawnMock = vi.hoisted(() => vi.fn<SpawnFn>(() => fakeChild()));
vi.mock('child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('child_process')>()),
  spawn: spawnMock
}));

// Every program is "on PATH", so the outcome does not depend on this machine.
vi.mock('../src/executor/command-path.js', async () => {
  const { fakeExecutablePath } = await import('./helpers/fake-path.js');
  return { resolveWindowsCommand: async (command: string) => fakeExecutablePath(command) };
});
vi.mock('../src/executor/work-dir.js', async (importOriginal) => {
  const { fakeWithWorkDirectory } = await import('./helpers/fake-path.js');
  return { ...(await importOriginal<typeof import('../src/executor/work-dir.js')>()), withWorkDirectory: fakeWithWorkDirectory };
});

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createServer } from '../src/server.js';
import { setScope, PermissionTier } from '../src/config.js';
import { registry } from '../src/registry.js';
import { auditLogger } from '../src/utils/audit.js';

interface ToolReply {
  isError: boolean;
  payload: { success?: boolean; error?: unknown };
}

describe('active tools need a scope before they run', () => {
  let client: Client;

  beforeAll(async () => {
    const server = await createServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    client = new Client({ name: 'scope-gate-test', version: '0.0.0' });
    await client.connect(clientTransport);
  });

  afterAll(async () => {
    await client.close();
  });

  afterEach(() => {
    setScope([]);
    spawnMock.mockClear();
  });

  const call = async (name: string, args: Record<string, unknown>): Promise<ToolReply> => {
    const result = await client.callTool({ name, arguments: args });
    const [content] = result.content as Array<{ type: string; text: string }>;
    return { isError: result.isError === true, payload: JSON.parse(content.text) };
  };

  it('refuses a DANGEROUS tool with a target while the scope is empty, before any command runs', async () => {
    auditLogger.clear();

    const reply = await call('vanguard_traceroute', { target: 'example.com' });

    expect(reply.isError).toBe(true);
    expect(reply.payload.error).toMatchObject({ code: 'SCOPE_VIOLATION' });
    expect(JSON.stringify(reply.payload.error)).toContain('vanguard_set_scope');
    expect(spawnMock).not.toHaveBeenCalled();
    expect(auditLogger.getSecurityEvents().some(entry => entry.action === 'scope_required')).toBe(true);
  });

  it('still reports bad input as INVALID_INPUT, ahead of the scope rule', async () => {
    const reply = await call('vanguard_port_scan', { target: 'example.com', timeout: 'abc' });

    expect(reply.isError).toBe(true);
    expect(reply.payload.error).toMatchObject({ code: 'INVALID_INPUT' });
  });

  it('lets the tool run once a scope is set', async () => {
    setScope(['example.com']);

    const reply = await call('vanguard_traceroute', { target: 'outside.test' });

    // The gate let it through; the tool's own check then refused the target.
    expect(reply.isError).toBe(false);
    expect(reply.payload).toMatchObject({ success: false });
    expect(String(reply.payload.error)).toContain('not in scope');
  });

  it('does not affect DANGEROUS tools without a target or passive tools', async () => {
    const payloadGen = await call('vanguard_reverse_shell_gen', { lhost: '10.0.0.1', lport: 4444 });
    const passive = await call('vanguard_hash_identify', { hash: '5f4dcc3b5aa765d61d8327deb882cf99' });

    expect(payloadGen.isError).toBe(false);
    expect(passive.isError).toBe(false);
  });

  it('applies to password_gen only in its wordlist mode, which crawls a URL', async () => {
    const random = await call('vanguard_password_gen', { mode: 'random' });
    const wordlist = await call('vanguard_password_gen', { mode: 'wordlist', url: 'https://example.com/' });

    expect(random.isError).toBe(false);
    expect(random.payload).toMatchObject({ success: true });
    expect(wordlist.isError).toBe(true);
    expect(wordlist.payload.error).toMatchObject({ code: 'SCOPE_VIOLATION' });
  });

  // An undeclared flag would let a new active tool run with an empty scope.
  it('every DANGEROUS tool states whether it needs a scope', () => {
    const undeclared = registry.getAll()
      .filter(tool => tool.permission === PermissionTier.DANGEROUS && tool.requiresScope === undefined)
      .map(tool => tool.name);

    expect(undeclared).toEqual([]);
  });
});
