# ESP bundle sanitizer (local prototype, not published)

Status: prototype 0.0.1, local only. Nothing published, pushed, posted or sold.
Built 2026-12-14 by Boss Bot as the scout's top parallel candidate.

## What it does

`src/Protect-ESPBundle.ps1` takes an esp-triage-kit bundle (folder or .zip) and writes a
share-safe copy. It replaces identifying values with consistent tokens such as
[DEVICE-1], [USER-1], [TENANT-1], so the logs still read in order.

- Discovers values from structured fields: computer name and serial in device-info.json,
  tenant domain and tenant ID in the Autopilot registry and JSON, user names in
  C:\Users\<name> paths and CMTrace context="DOMAIN\user", user SIDs, email addresses/UPNs.
- Adds generic patterns for emails, user SIDs, MAC addresses and IPv4 addresses.
- Keeps what diagnosis needs: app, policy and product-code GUIDs, error codes, timestamps,
  IME version numbers, Microsoft domains.
- `-ExtraTerm "Company Name"` hides org-specific names the patterns cannot know.
- Binary files (cab, evtx, etl) are not copied and are listed in the report, because they
  cannot be sanitized reliably as text.
- Writes sanitize-report.txt (counts by type, residual scan, optional triage check) and a
  PRIVATE token map outside the sanitized output. Never share the map.
- `-AnalyzerPath <Test-ESPFailurePatterns.ps1>` reruns the kit analyzer before and after
  and reports PASS only if status and finding IDs are unchanged.
- Read-only on the input. Windows PowerShell 5.1 compatible, ASCII only, parses with 0 errors
  and 0 PowerShell 7-only syntax nodes (checked under pwsh 7.7.0; not yet run on real 5.1).

## Run

    pwsh -NoProfile -File src/Protect-ESPBundle.ps1 -InputPath <bundle folder or zip> \
      -OutputPath ./out/run1 -AnalyzerPath ../../src/Test-ESPFailurePatterns.ps1

## Test results (2026-12-14, pwsh 7.7.0 on the box)

- All 11 kit fixtures: residual scan clean, triage check PASS (same status and finding IDs).
- Fixture 09 (corrupted IME log with NUL bytes) first FAILED because the NUL-filled log was
  classed as binary and dropped. Fixed by always treating known text extensions as text.
- PII-injected copy of fixture 08 (`tests/pii-injected/`, synthetic names only): computer name,
  serial, tenant domain, tenant ID, user SID, email, C:\Users name, DOMAIN\user and one IP were
  replaced. Zip input worked. A BOM-less UTF-16 LE log was decoded, sanitized and written back
  as UTF-16. Output zip is `out/ziprun/pii-sanitized.zip`.

## Known limits (prototype)

- Only tested on synthetic fixtures. Real bundles (MDM diagnostic zips, "Collect diagnostics"
  downloads, multi-user ESP trees with real UPNs) are untested.
- Cannot find every name: free-text names, Wi-Fi SSIDs, org names inside app names, and
  hostnames that never appear in a structured field need `-ExtraTerm` and a human review.
- Binary diagnostics (MDMDiag.cab, .evtx) are dropped, so a sanitized copy can lose evidence
  that only lives in those files.
- Not a compliance guarantee. The report says to review before sharing.

## Public-shape fixtures and fixes (2026-12-16)

Three fixtures in `tests/public-shape/` use public real-world log wording with made-up
identifiers (sources in `SOURCES.md`). Planted values are listed in `tests/planted-identifiers.json`.

Leaks found with the 2026-12-14 prototype and fixed:
- `.reg` export form `"Name"="value"` (MDMDiagReport_RegistryDump.Reg): tenant domain, tenant ID
  and BIOS SystemSerialNumber were not discovered, so they leaked.
- Entra user object ID in IME "for user = <guid>" lines leaked.
- IPv6 addresses and bare 12-hex MAC addresses ("MAC address 3C52821A9F4B") leaked.
- Wi-Fi SSID leaked. Now replaced when written as "SSID <name>" or <ssid>name</ssid>.
- Hardening: device names from CloudAssignedDeviceName / event XML <Computer>, and user names from
  relative Users\<name>\ folders. A bare CMTrace context (machine account) is no longer treated as a user.

Tests: `pwsh -NoProfile -c "Invoke-Pester ./tests/Protect-ESPBundle.Tests.ps1 -Output Detailed"`
