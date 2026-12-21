# Changelog

All notable changes to mcp-vanguard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Nine tools call programs that were not on the WSL allowlist, so those
  programs never ran (exploit_search and ssh_audit fell back to an online
  search and a banner grab). They are now on it, and each tool checks every
  argument it passes:
  - `vanguard_hash_crack` (john): John format names only, and wordlists
    only under `/usr/share/seclists/` or `/usr/share/wordlists/`.
  - `vanguard_password_gen` in wordlist mode (cewl): an http(s) URL, with
    the scope checked on its host and the normalized URL passed to CeWL;
    whole spider depths from 0 to 5 and word lengths from 1 to 64.
  - `vanguard_exploit_search` (searchsploit): searchsploit runs its search
    terms through bash `eval`, so a term like `$(id)` would run as a
    command. A query is now at most 10 words made of letters, digits and
    `. _ : + -`, none starting with `-`, also when the tool falls back to
    the online search.
  - `vanguard_ssh_audit`, `vanguard_smb_enum`, `vanguard_ldap_enum` and
    `vanguard_snmp_enum`: a hostname or IP address, normalized, and whole
    ports. An SNMP OID or LDAP base DN cannot start with `-`, including a
    base DN the LDAP server reports. An SMB user name cannot contain `%`,
    where smbclient would split it into the password.
  - `vanguard_arp_scan`: an IPv4 address, a range or `localnet` (which a
    non-empty scope must list), and an interface name.
  - `vanguard_helm_audit`: a chart directory, repo/chart reference or
    release name (no flags, no URLs), and a values file given as an
    absolute `.yaml` or `.yml` path. A repo/chart reference downloads the
    chart from a repository configured in helm.
- `vanguard_smb_enum` no longer runs enum4linux. The classic Perl script
  builds shell command lines from the user name, the password, and the
  workgroup and share names the target reports, so a hostile SMB server
  could run commands on the machine running the scan.
- A test now fails when a tool declares or calls a WSL program that is not
  on the allowlist, calls `executeWSL` with a program that is not a string
  literal, or runs `cat` from any tool other than `vanguard_helm_audit`.
- `vanguard_smb_enum` gives smbclient the password in the `PASSWD`
  environment variable, not in `--user=<user>%<password>`. Every process in
  the WSL distro can read a command line; only the same user can read a
  program's environment. For this, the `env` option of `executeWSL` now
  reaches the Linux program: wsl.exe passes on only the variables that
  `WSLENV` names, so each one is added to it.
- A program may write up to 16 MiB to stdout and 16 MiB to stderr. One that
  writes more is stopped, its output is discarded, and the run is reported
  as failed with that reason. Output was collected without a limit, and
  much of it comes from the target (banners, responses, share names), so a
  hostile target could make the server run out of memory. The output is
  discarded, not cut, because tools would read cut output as a complete
  result.

### Removed
- **Breaking:** `vanguard_container_escape`. It inspected the WSL distro the
  server runs in, never a target, and its environment check reported the
  operator's own secrets. It never ran, because `bash` is not on the
  allowlist.

### Changed
- `vanguard_smb_enum` lists shares only, with smbclient; the users, OS and
  workgroup came from enum4linux. A failed listing, including a refused
  logon (which smbclient prints on stdout), is now a failure, not success
  with no shares.
- `vanguard_exploit_search` filters `type` on the results. It passed `-t`,
  which makes searchsploit search titles only and read the type as a
  search word. `totalFound` counts every match, not only those within
  `limit`, and `limit` must be a whole number from 1 to 200.
- `vanguard_ldap_enum` uses `ldaps://` on ports 636 and 3269 (Global
  Catalog) and brackets IPv6 addresses. Its `anonymous` option is gone: it
  never changed anything, and the bind is always anonymous.
- `vanguard_snmp_enum` reaches IPv6 agents over `udp6`.
- `npm publish` empties `dist` before building, so a removed module such as
  `container-escape.js` is not published from an old build.
- `vanguard_arp_scan` notes that in WSL 2 with NAT networking only the WSL
  virtual network is reachable by ARP.
- `vanguard_hash_crack` reads the result with the format the hash was
  cracked as (`john --show` without it reports nothing cracked), and says
  when john guessed the hash type, as it does with 32 hex digits (LM).

### Fixed
- Program output is decoded once it is complete. A non-ASCII character
  whose bytes arrived in two reads (for example in a share or host name)
  came out as replacement characters.

## [2.8.0] - 2026-12-14

### Security
- Fix OS command injection on Windows (GHSA-67j6-cm46-42gc, high). Tool
  arguments such as a scan target or a nameserver reached a shell:
  `executeWindows` spawned with `shell: true`, and `executeWSL` quoted
  arguments for cmd.exe but ran them through `bash -c`, which expands
  `$(...)` and backticks. Affects every version up to 2.7.0.
  - Both executors now start the program without a shell (`shell: false`,
    `wsl --exec`), so each argument reaches it as one literal value.
  - Commands must be bare allowlisted names; `powershell` is no longer on
    the Windows allowlist. The unused `skipValidation` option and the
    `addToAllowlist` / `addToWSLAllowlist` functions are gone, so the
    allowlists are fixed at build time.
  - Tools that build command lines (port scan, ping sweep, service and OS
    detection, traceroute, DNS zone transfer) accept only a hostname, IP
    address or CIDR range, and pass the normalized value to the command.
    Nameservers, including those auto-detected from DNS, are checked too.
    Names that tools read as addresses or ranges (`10.0.0.1-5`,
    `0x7f000001`, `1.2.3`) are refused.
  - `hash_crack` writes the hash to a temporary file from Node instead of
    through `bash -c`.
  - `nuclei_scan` refuses a target with commas or spaces, which nuclei
    would split into several targets the scope check never saw, and passes
    nuclei the normalized URL or host whose scope it checked.
  - Reported by Dmitry Sergeev (https://github.com/SergeevDmitry), found
    with mcp-scanner (https://github.com/devlab-group/mcp-scanner).
- `extractHost` no longer searches the text for a URL when the input does
  not parse as one. `evil.test/?u=https://in-scope.test` used to be checked
  as `in-scope.test` while the tool contacted `evil.test`; such input is
  now returned unchanged and fails the scope check. It also no longer
  swaps `FUZZ` for `test` before parsing: `https://myFUZZ.com/` was checked
  as `mytest.com` while the tool contacted `myfuzz.com` (found by Dmitry
  Sergeev while reviewing the fix). This affects every tool that checks the
  scope of a URL.
- Scope matching is exact: a target that is not a hostname, IP address or
  CIDR range is never in scope, and CIDR rules match by address
  containment. Before, `x & calc & .example.com` passed a scope of
  `example.com`, and any string containing a CIDR rule passed that rule.
- On Windows, programs (including `wsl.exe`) are started by their absolute
  path, looked up only in the directories of `PATH`. Node, like cmd.exe
  before it, looks in the current directory first, so an `nmap.exe` or
  `ping.exe` left in the server's working directory (for example a cloned
  repository) ran instead of the real program. Affects every version up
  to 2.7.0.
- Every program starts in a new empty directory, created in the user's
  temp folder for that run and removed afterwards, not in the server's
  working directory. Programs read from their working directory: nuclei
  looks there for a relative template path before its templates directory,
  and Windows searches it for DLLs. On Windows the temp folder must be a
  drive-letter path (not UNC). In WSL the program is started through
  `env -C <directory> --`, which refuses to run it when it cannot enter
  that directory; wsl.exe's own `--cd` and directory translation instead
  fall back to `/` or the Linux home directory.
- `vanguard_ffuf` reads wordlists only by built-in name or as one file
  under `/usr/share/seclists/` or `/usr/share/wordlists/`. Any path was
  accepted, and ffuf sends every line of the file to the target and echoes
  it in the results, so a call could read a local file such as
  `~/.aws/credentials` and send it to the target. Commas are refused too,
  since ffuf splits `-w` on them. ffuf also gets the normalized URL whose
  host was checked, and `FUZZ` is refused in the user name or password,
  where a word could move the request to another host.
- `vanguard_nuclei_scan` accepts only relative template paths made of
  letters, digits, `.`, `_`, `-` and `/`, starting with a letter or digit: no
  absolute paths, `..`, URLs, commas or spaces. Started in the empty
  directory above, nuclei finds them in its templates directory.

### Changed
- **Breaking:** DANGEROUS tools that take a target now refuse to run while
  the scope is empty, as the README already described. Call
  `vanguard_set_scope` first. Passive (SAFE) tools, DANGEROUS tools with no
  target and `password_gen` in random mode are not affected.
- **Breaking:** `vanguard_set_scope` and `vanguard_scope_manager` no longer
  store entries that are not a hostname, `*.domain`, IP address or CIDR
  range (for example `https://example.com` or `example.com:443`). Such
  entries never matched anything; they are now listed as ignored. When
  every entry is unusable the scope is left unchanged and the call fails.
- **Breaking (Windows):** programs are started without `cmd.exe`, so
  `.cmd` / `.bat` shims are no longer found. Install nmap, ffuf and nuclei
  as `.exe` files on the `PATH`. A tool whose program is only a shim now
  falls back to WSL: `checkCommandExists` looks for an `.exe` or `.com` on
  `PATH` instead of running `where`, which is no longer on the Windows
  allowlist.
- **Breaking:** `vanguard_ffuf` refuses wordlists outside the directories
  above, URLs without `http://` or `https://`, and `FUZZ` outside the
  URL's path or query (fuzzing the host name is not supported).
  `vanguard_nuclei_scan` refuses absolute template paths, `..` and URLs.
- **Breaking (WSL):** the distro needs GNU coreutils 8.28 or later, for
  `env -C` (any current Kali, Debian or Ubuntu has it), and must mount the
  Windows drive that holds the temp folder (the default `/mnt/<drive>`
  automount). Otherwise every WSL command fails with exit code 125.
- `vanguard_ffuf` runs ffuf in WSL when it is installed there, since its
  wordlists are Linux paths, and the Windows ffuf otherwise. The Windows
  ffuf reads `/usr/share/...` from the root of the temp folder's drive
  (for example `C:\usr\share\seclists\`); its error says so when it fails.
- `vanguard_nuclei_scan` reports a run that failed without output (for
  example, WSL could not enter the work directory, or none could be
  created) as a failure. It used to return success with no findings.
- `executeWindows` starts programs only on Windows; on other systems it
  reports the command as not found.
- `executeWindows`, `executeWSL` and `executeWithRetry` no longer take a
  `cwd` option, and both executors share one `runProcess`. A command that
  cannot start (not on `PATH`, no work directory, refused by the OS) is
  audit-logged once, with no exit code, and never rejects. At the timeout
  a program gets SIGTERM, then SIGKILL 5 seconds later, and the call
  returns even if a child the program started still holds its output.
  `checkWSLAvailable` and `checkWSLDistroAvailable` now have the configured
  timeout and are audit-logged.
- `hash_crack` reports a John the Ripper failure instead of "Password not
  found in wordlist".
- Removed the unused `escapeShellArg` and `escapeShellArgs` helpers.
- Added `npm run typecheck`, which also type-checks the tests.

## [1.1.0] - 2025-01-30

### Added

#### New Tools
- `vanguard_ssl_check` - SSL/TLS certificate analysis with security grading
- `vanguard_cors_check` - CORS misconfiguration detection
- `vanguard_robots_sitemap` - Parse robots.txt and sitemap.xml
- `vanguard_js_endpoints` - Extract endpoints and secrets from JavaScript
- `vanguard_param_miner` - Hidden parameter discovery
- `vanguard_cve_lookup` - CVE database search (NVD)
- `vanguard_export_html` - Convert markdown reports to styled HTML

#### Infrastructure
- Global caching system for API responses
- Rate limiter with per-domain configuration
- ESLint and Prettier configuration
- GitHub Actions CI workflow
- Comprehensive documentation

### Changed
- Server version bumped to 1.1.0
- Improved tool descriptions
- Better error handling across all tools

## [1.0.0] - 2025-01-30

### Added

#### Core Features
- MCP Server implementation with stdio transport
- Windows/WSL bridge for Kali tools integration
- Scope management system
- Permission tiers (SAFE, DANGEROUS, BLOCKED)

#### Reconnaissance Tools
- `vanguard_subdomain_enum` - Subdomain enumeration via crt.sh
- `vanguard_port_scan` - Port scanning with nmap/TCP fallback
- `vanguard_whois` - WHOIS lookups via RDAP
- `vanguard_dns_records` - DNS record queries

#### Web Tools
- `vanguard_ffuf` - Web fuzzing integration
- `vanguard_nuclei_scan` - Vulnerability scanning
- `vanguard_headers_check` - Security headers analysis
- `vanguard_tech_detect` - Technology fingerprinting
- `vanguard_wayback` - Wayback Machine search

#### OSINT Tools
- `vanguard_cert_search` - Certificate transparency search
- `vanguard_github_dorks` - GitHub dork generation

#### Utility Tools
- `vanguard_set_scope` - Define authorized targets
- `vanguard_check_scope` - Verify scope
- `vanguard_generate_report` - Markdown report generation

### Security
- Scope enforcement on all active tools
- Permission-based tool access
- Rate limiting to prevent abuse
