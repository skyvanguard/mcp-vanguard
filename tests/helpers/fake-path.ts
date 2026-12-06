/** Where the tests pretend PATH holds every program: `C:\bin\<name>.exe`. */
export function fakeExecutablePath(command: string): string {
  return `C:\\bin\\${command}.exe`;
}

/** The work directory tool-level tests hand the executors instead of a real one. */
export const FAKE_WORK_DIRECTORY = 'C:\\work';

/** Stands in for `withWorkDirectory`: runs the task in FAKE_WORK_DIRECTORY, touching no disk. */
export async function fakeWithWorkDirectory<T>(task: (dir: string) => Promise<T>): Promise<{ ok: true; value: T }> {
  return { ok: true, value: await task(FAKE_WORK_DIRECTORY) };
}
