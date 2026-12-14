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

  describe('output limit', () => {
    // Writes 1 KiB to the given stream every millisecond, until killed.
    const flood = (stream: 'stdout' | 'stderr'): string =>
      `const chunk = 'x'.repeat(1024); setInterval(() => process.${stream}.write(chunk), 1);`;

    const stopped = 'Stopped: the program wrote more than 4096 bytes of output.';

    // Tools treat any stdout as a usable result, so none may be left.
    it('stops a program that writes more than the limit to stdout, and discards its output', async () => {
      const started = Date.now();

      const result = await runProcess(process.execPath, ['-e', flood('stdout')], { ...options(20000), maxOutputBytes: 4096 });

      expect(result).toMatchObject({ success: false, stdout: '', stderr: stopped, timedOut: false });
      expect(Date.now() - started).toBeLessThan(10000);
    });

    it('stops a program that writes more than the limit to stderr', async () => {
      const program = `process.stdout.write('partial result'); ${flood('stderr')}`;

      const result = await runProcess(process.execPath, ['-e', program], { ...options(20000), maxOutputBytes: 4096 });

      expect(result).toMatchObject({ success: false, stdout: '', stderr: stopped, timedOut: false });
    });

    it('counts each stream on its own', async () => {
      const program = "process.stdout.write('o'.repeat(3000)); process.stderr.write('e'.repeat(3000));";

      const result = await runProcess(process.execPath, ['-e', program], { ...options(), maxOutputBytes: 4096 });

      expect(result).toEqual({ success: true, stdout: 'o'.repeat(3000), stderr: 'e'.repeat(3000), exitCode: 0, timedOut: false });
    });

    it('lets a program write exactly the limit', async () => {
      const result = await runProcess(process.execPath, ['-e', "process.stdout.write('x'.repeat(4096))"], { ...options(), maxOutputBytes: 4096 });

      expect(result).toMatchObject({ success: true, exitCode: 0 });
      expect(result.stdout).toHaveLength(4096);
    });

    it('logs the stopped program once', async () => {
      const logSpy = vi.spyOn(auditLogger, 'logCommandExecution');

      await runProcess(process.execPath, ['-e', flood('stdout')], { ...options(20000), maxOutputBytes: 4096 });
      await settle();

      expect(logSpy).toHaveBeenCalledTimes(1);
    });
  });

  it('reads a character whose bytes arrive in two chunks', async () => {
    const program = [
      "const bytes = Buffer.from('ñ€');",
      'process.stdout.write(bytes.subarray(0, 3));',
      'setTimeout(() => process.stdout.write(bytes.subarray(3)), 200);'
    ].join('\n');

    const result = await runProcess(process.execPath, ['-e', program], options());

    expect(result).toMatchObject({ success: true, stdout: 'ñ€' });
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
