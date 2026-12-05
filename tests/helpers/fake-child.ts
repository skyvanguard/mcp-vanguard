import { EventEmitter } from 'node:events';
import type { SpawnOptions } from 'node:child_process';

export type FakeChild = EventEmitter & {
  stdout: EventEmitter;
  stderr: EventEmitter;
  kill: () => void;
};

/** The shape of `spawn` as the executors call it, for typing `vi.fn`. */
export type SpawnFn = (command: string, args: readonly string[], options: SpawnOptions) => FakeChild;

/**
 * Stands in for `child_process.spawn`'s return value: a process that writes
 * `stdout` (if any) and exits with `exitCode` once the caller has attached
 * its listeners.
 */
export function fakeChild(exitCode = 0, stdout = ''): FakeChild {
  const child: FakeChild = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    kill: () => undefined
  });
  setImmediate(() => {
    if (stdout) child.stdout.emit('data', Buffer.from(stdout));
    child.emit('close', exitCode);
  });
  return child;
}
