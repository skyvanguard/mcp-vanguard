# Changelog

All notable changes to mcp-vanguard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.8.0] - 2026-12-05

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
- `extractHost` no longer searches the text for a URL when the input does
  not parse as one. `evil.test/?u=https://in-scope.test` used to be checked
  as `in-scope.test` while the tool contacted `evil.test`; such input is
  now returned unchanged and fails the scope check. This affects every tool
  that checks the scope of a URL.
  - Reported by Dmitry Sergeev (https://github.com/SergeevDmitry), found
    with mcp-scanner (https://github.com/devlab-group/mcp-scanner).
- Scope matching is exact: a target that is not a hostname, IP address or
  CIDR range is never in scope, and CIDR rules match by address
  containment. Before, `x & calc & .example.com` passed a scope of
  `example.com`, and any string containing a CIDR rule passed that rule.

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
  as `.exe` files on the `PATH`.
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
