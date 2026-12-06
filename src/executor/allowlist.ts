/** A bare program name: no path, no extension, nothing a shell would read. */
const BARE_COMMAND_NAME = /^[a-z0-9_-]+$/;

/** Whether `command` is a bare program name, with no path or extension. */
export function isBareCommandName(command: string): boolean {
  return BARE_COMMAND_NAME.test(command);
}

/**
 * Whether `command` is a bare program name on `allowlist`.
 *
 * Paths and extensions are refused rather than stripped, so `C:\tmp\nmap.exe`
 * or `/tmp/nmap` cannot pass as `nmap`.
 */
export function isAllowedCommand(command: string, allowlist: ReadonlySet<string>): boolean {
  return isBareCommandName(command) && allowlist.has(command);
}
