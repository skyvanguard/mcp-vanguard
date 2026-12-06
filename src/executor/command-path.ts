import { stat } from 'node:fs/promises';
import { win32 } from 'node:path';
import { isBareCommandName } from './allowlist.js';

// What Node (libuv) appends, in this order, to a name with no extension.
// It never starts .bat or .cmd files without a shell.
const EXECUTABLE_EXTENSIONS = ['.com', '.exe'] as const;

// A drive-absolute (C:\...) or UNC (\\server\share) directory. Anything else
// in PATH (".", "bin", "C:tools") depends on the working directory.
const ABSOLUTE_WINDOWS_DIR = /^(?:[A-Za-z]:[\\/]|\\\\[^\\/])/;

export interface ResolveOptions {
  platform?: NodeJS.Platform;
  pathEnv?: string;
  isFile?: (candidate: string) => Promise<boolean>;
}

/**
 * The absolute path of the Windows program a bare command name refers to,
 * looking only in the absolute directories of PATH, or `undefined` if there
 * is none (or this is not Windows).
 *
 * Spawn the returned path instead of the bare name: given a bare name, Node
 * looks in the current directory before PATH (unless
 * NoDefaultCurrentDirectoryInExePath is set), so an `nmap.exe` or `wsl.exe`
 * left in the server's working directory, such as a cloned repository, would
 * run instead of the real program.
 */
export async function resolveWindowsCommand(
  command: string,
  options: ResolveOptions = {}
): Promise<string | undefined> {
  const {
    platform = process.platform,
    pathEnv = process.env.PATH ?? '',
    isFile = isRegularFile
  } = options;

  if (platform !== 'win32' || !isBareCommandName(command)) return undefined;

  for (const entry of pathEnv.split(';')) {
    const dir = entry.replace(/^"(.*)"$/, '$1');
    if (!ABSOLUTE_WINDOWS_DIR.test(dir)) continue;

    for (const extension of EXECUTABLE_EXTENSIONS) {
      const candidate = win32.join(dir, command + extension);
      if (await isFile(candidate)) return candidate;
    }
  }

  return undefined;
}

// App execution aliases (WindowsApps) fail `stat` with EACCES and are skipped;
// none of the allowlisted programs ships only as one.
async function isRegularFile(candidate: string): Promise<boolean> {
  try {
    return (await stat(candidate)).isFile();
  } catch {
    return false;
  }
}
