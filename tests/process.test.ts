import { describe, it, expect, afterEach, vi } from 'vitest';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runProcess, type ProcessOptions } from '../src/executor/process.js';
import { auditLogger } from '../src/utils/audit.js';

// Real processes: Node itself stands in for the program.
const options = (timeout = 10000): ProcessOptions => ({
  cwd: tmpdir(),
  timeout,
  auditName: 'test-program',
  auditArgs: ['x'],
  startTime: Date.now()
});

// Lets any 'close' that follows an 'error' arrive before the assertions.
const settle = () => new Promise(resolve => setTimeout(resolve, 100));

afterEach(() => {
  vi.restoreAllMocks();
});

describe('runProcess', () => {
  it('returns the exit code and output of a program that ran', async () => {
    const result = await runProcess(process.execPath, ['-e', 'process.stdout.write(" out "); process.exit(3)'], options());

    expect(result).toEqual({ success: false, stdout: 'out', stderr: '', exitCode: 3, timedOut: false });
  });

  it('kills a program that runs past the timeout', async () => {
    const result = await runProcess(process.execPath, ['-e', 'setTimeout(() => {}, 20000)'], options(200));

    expect(result.timedOut).toBe(true);
    expect(result.success).toBe(false);
  });

  it('gives up on a killed program whose output pipes stay open, instead of waiting forever', async () => {
    // The program starts a child that inherits its stdout and outlives it
    // (detached: on Windows a child is otherwise killed with its parent).
    const program = [
      "require('child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 6000)'], { stdio: 'inherit', detached: true });",
      'setTimeout(() => {}, 20000);'
    ].join('\n');
    const started = Date.now();

    const result = await runProcess(process.execPath, ['-e', program], { ...options(300), killGraceMs: 300 });

    expect(result).toMatchObject({ success: false, exitCode: null, timedOut: true });
    expect(Date.now() - started).toBeLessThan(4000);
  });

  it('logs a program that could not start once, with no exit code', async () => {
    const logSpy = vi.spyOn(auditLogger, 'logCommandExecution');

    const result = await runProcess(join(tmpdir(), 'mcp-vanguard-no-such-program'), [], options());
    await settle();

    expect(result).toMatchObject({ success: false, stdout: '', exitCode: null, timedOut: false });
    expect(result.stderr).toContain('ENOENT');
    expect(logSpy).toHaveBeenCalledTimes(1);
    expect(logSpy).toHaveBeenCalledWith('test-program', ['x'], null, expect.any(Number));
  });

  it('resolves, instead of rejecting, when spawn throws on an argument', async () => {
    const logSpy = vi.spyOn(auditLogger, 'logCommandExecution');

    const result = await runProcess(process.execPath, ['nul\0byte'], options());

    expect(result).toMatchObject({ success: false, exitCode: null, timedOut: false });
    expect(logSpy).toHaveBeenCalledWith('test-program', ['x'], null, expect.any(Number));
  });
});
