import { describe, it, expect, beforeEach, vi } from 'vitest';
import { fakeChild, type SpawnFn } from './helpers/fake-child.js';

// Capture every spawn: these tests check what reaches the OS, not the tools.
const spawnMock = vi.hoisted(() => vi.fn<SpawnFn>());
vi.mock('child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('child_process')>()),
  spawn: spawnMock
}));

import { executeWindows } from '../src/executor/windows.js';
import { executeWSL } from '../src/executor/wsl.js';
import { isAllowedCommand } from '../src/executor/allowlist.js';

// Strings that run a second command if any shell (cmd.exe or bash) reads them.
const HOSTILE_ARGS = [
  'example.com & calc',
  'x | whoami',
  '$(id)',
  '`id`',
  'a; id',
  '%COMSPEC%',
  'q"uo\'te',
  'two words'
];

describe('executors start programs without a shell', () => {
  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockImplementation(() => fakeChild());
  });

  it('executeWindows passes each argument as its own literal argv entry, with shell: false', async () => {
    await executeWindows('nslookup', ['-type=AXFR', ...HOSTILE_ARGS]);

    expect(spawnMock).toHaveBeenCalledTimes(1);
    const [command, args, options] = spawnMock.mock.calls[0];
    expect(command).toBe('nslookup');
    expect(args).toEqual(['-type=AXFR', ...HOSTILE_ARGS]);
    expect(options.shell).toBe(false);
  });

  it('executeWSL uses wsl --exec, never bash -c, and keeps arguments literal', async () => {
    await executeWSL('dig', ['AXFR', ...HOSTILE_ARGS], { distro: 'kali-linux' });

    expect(spawnMock).toHaveBeenCalledTimes(1);
    const [command, args, options] = spawnMock.mock.calls[0];
    expect(command).toBe('wsl');
    expect(args).toEqual(['-d', 'kali-linux', '--exec', 'dig', 'AXFR', ...HOSTILE_ARGS]);
    expect(args).not.toContain('bash');
    expect(args).not.toContain('--');
    expect(options.shell).toBeFalsy();
  });

  it('refuses commands that are not allowlisted, without spawning', async () => {
    const win = await executeWindows('powershell', ['-Command', 'calc']);
    const wsl = await executeWSL('bash', ['-c', 'id']);

    expect(win.success).toBe(false);
    expect(win.stderr).toContain('Command not allowed');
    expect(wsl.success).toBe(false);
    expect(wsl.stderr).toContain('Command not allowed in WSL');
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('refuses a path or extension that only ends in an allowlisted name', async () => {
    const results = await Promise.all([
      executeWindows('C:\\tmp\\nmap.exe', []),
      executeWindows('nmap.bat', []),
      executeWSL('/tmp/nmap', [])
    ]);

    for (const result of results) {
      expect(result.success).toBe(false);
    }
    expect(spawnMock).not.toHaveBeenCalled();
  });
});

describe('isAllowedCommand', () => {
  const allowlist = new Set(['nmap', 'ssh-audit']);

  it('accepts bare allowlisted names only', () => {
    expect(isAllowedCommand('nmap', allowlist)).toBe(true);
    expect(isAllowedCommand('ssh-audit', allowlist)).toBe(true);
    expect(isAllowedCommand('NMAP', allowlist)).toBe(false);
    expect(isAllowedCommand('nmap ', allowlist)).toBe(false);
    expect(isAllowedCommand('nmap&calc', allowlist)).toBe(false);
    expect(isAllowedCommand('curl', allowlist)).toBe(false);
  });
});
