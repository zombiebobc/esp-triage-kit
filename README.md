# esp-triage-kit

A read-only collector and offline analyzer for failed or stuck Windows Autopilot **Enrollment Status Page (ESP)** deployments, plus an L1/L2 runbook that maps each finding to verification steps, a fix and escalation criteria.

Run one script from Shift+F10 at OOBE. Get one `.zip` and a plain-text summary that says which known ESP failure pattern you hit, the exact log line that proves it, and which runbook section to follow.

- Windows PowerShell 5.1 (OOBE) and PowerShell 7+.
- Read-only on the device. No registry writes, no service restarts, no installs.
- No dependencies. MIT licensed.

## What it detects

| ID | Severity | Signature |
| --- | --- | --- |
| ESP-001 | High | LOB MSI app mixed into ESP, never reports completion |
| ESP-002 | High | MSI `1618` install collision, or Company Portal `0x80244007` / `0x8024401c` |
| ESP-003 | High | Win32 detection rule failure `0x87D1041C` |
| ESP-004 | High | Microsoft 365 Apps (Click-to-Run) timeout or `0x81036502` during ESP |
| ESP-005 | Medium | Managed installer or IME app-tracking race (GRS skip, "Waiting for install status") |
| ESP-006 | High | Certificate Connector, SCEP or PKCS profile failure (`0x80072ee2`, `0x80072efd`, `0x8018002b`) |

Signatures live in [`src/patterns.json`](src/patterns.json) (versioned, regex-based, each with a fix summary and a runbook anchor).

## Quickstart: Shift+F10 at OOBE

1. Copy this folder to a USB stick (example: `E:\esp-triage-kit`).
2. On the failed device, at the ESP error screen or any OOBE screen, press **Shift+F10** (some laptops: **Fn+Shift+F10**). A command prompt opens.
3. Find the USB drive letter:
   ```cmd
   powershell -NoProfile -Command "Get-PSDrive -PSProvider FileSystem"
   ```
4. Run the collector and write the bundle back to the USB stick:
   ```cmd
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File E:\esp-triage-kit\src\Invoke-ESPTriage.ps1 -OutputPath E:\
   ```
5. Read the result on screen, or open `E:\ESPTriage-<timestamp>\triage-summary.txt`. Take `E:\ESPTriage-<COMPUTER>-<timestamp>.zip` to your desk or attach it to the ticket.

Without `-OutputPath` the bundle goes to `C:\Temp\ESPTriage-<timestamp>` and `C:\Temp\ESPTriage-<COMPUTER>-<timestamp>.zip`.

Useful switches:

| Switch | Effect |
| --- | --- |
| `-OutputPath <folder>` | Where the staging folder and `.zip` are written |
| `-EventLogDays <n>` | Days of event history to export (default 7) |
| `-SkipMdmDiagnostics` | Skip `MdmDiagnosticsTool.exe` (faster, smaller bundle) |
| `-IncludeCommunityDiagnostics` | If `Get-AutopilotDiagnosticsCommunity` is **already installed**, capture its output too |
| `-NoZip` | Leave the folder only |

## Analyze a bundle on your own machine

```powershell
.\src\Test-ESPFailurePatterns.ps1 -InputPath .\ESPTriage-PC01-20261130-144510.zip -OutputPath .\out
```

`-InputPath` accepts a bundle `.zip`, an extracted bundle folder, or a folder of loose IME `.log` files. Damaged input is handled: NUL-filled or truncated IME logs, invalid UTF-8, BOM-less UTF-16 exports, empty files and malformed JSON are read or skipped without stopping the run, and malformed timestamps are reported as blank instead of guessed. A locale-independent rule catches MSI `1618` on non-English Windows. Output is `triage-summary.txt` and `triage-summary.json` (for ticketing or scripting). Use `-PassThru` to get the result object.

## Sample output

Real output from `Test-ESPFailurePatterns.ps1` against the anonymized fixture `tests/fixtures/08-multi-failure-esp` ([txt](samples/sample-triage-summary.txt), [json](samples/sample-triage-summary.json)):

```text
ESP TRIAGE SUMMARY
==================
Tool:          esp-triage-kit 0.1.0 (patterns 2026.12.1, schema 1)
Generated:     2026-12-02 17:33:08 -06:00
Input:         08-multi-failure-esp
Device:        PC-FIX08 | Virtual Machine | OS build 26100.4061
Collected:     2026-11-30 14:45:10 -06:00
Files scanned: 11 (0 skipped: binary, cab or oversize; 0 empty)
Status:        ATTENTION / 3 KNOWN SIGNATURE(S) MATCHED (High: 2, Medium: 1, Low: 0)

[1] ESP-003  High    Win32 detection rule failure (0x87d1041c)
    Matched rules: ESP-003-R1   Evidence lines: 1
    - IME-Logs/AppWorkload.log:11 @ 2026-11-30 14:04:56
      [Win32App][ReportingManager] Application e3f5a7c9-1b2d-4e6f-8a0b-3c5d7e9f1a2b was not detected after installation completed successfully. EnforcementErrorCode: -2016345060 (0x87D1041C)
    Likely fix:    Fix the detection rule: confirm the exact path, registry key (32-bit vs 64-bit view), MSI product code or version on a test device, then upload a new revision. Check that the installer is not user-context only.
    Escalate when: The detection rule is verified on a test device and the app still reports 0x87d1041c.
    Runbook:       docs/L1-DECISION-TREE.md#esp-003-win32-detection-rule-failure-0x87d1041c

[2] ESP-006  High    Certificate Connector, SCEP or PKCS profile failure
    Matched rules: ESP-006-R1   Evidence lines: 1
    - events/DeviceManagement-Enterprise-Diagnostics-Provider-Admin.txt:5 @ 2026-11-30 14:03:11
      Event 32 (Error): MDM ConfigurationManager: Command failure status. Configuration Source ID: ({5B7C9D1E-2F3A-4B5C-6D7E-8F9A0B1C2D3E}), Enrollment Name: (MDMDeviceWithAAD), Provider Name: (ClientCertificateInstall), Command Type: (Add: from Replace or Add), CSP URI: (./Device/Vendor/MSFT/ClientCertificateInstall/PFXCertInstall/ContosoUserAuth/PKCS), Result: (Unknown Win32 Error code: 0x80072efd).
    Likely fix:    Check the Intune Certificate Connector status in the Intune admin center (Tenant administration, Connectors and tokens), restart or renew the connector on its server, confirm NDES / CA reachability, then retry enrollment.
    Escalate when: The connector shows healthy but every device fails the same certificate profile, or the CA is managed by another team.
    Runbook:       docs/L1-DECISION-TREE.md#esp-006-certificate-connector-scep-or-pkcs-profile-failure

[3] ESP-005  Medium  Managed installer or IME app-tracking race
    Matched rules: ESP-005-R1   Evidence lines: 1
    - IME-Logs/AppWorkload.log:12 @ 2026-11-30 14:06:30
      [Win32App][GRSManager] App with id: a1d0c3e5-58b2-4f1e-8c77-0e9f3b2a6d14 is not expired, will be skipped. Last attempt: 11/30/2026 8:05:12 PM UTC.
    Likely fix:    Let the IME complete one full check-in (up to 60 minutes after the race), avoid enabling the managed installer policy in the same ESP as blocking apps, and keep the blocking app list short.
    Escalate when: The same app stays skipped by GRS for more than 24 hours or 'Waiting for install status' persists across reboots.
    Runbook:       docs/L1-DECISION-TREE.md#esp-005-managed-installer-or-ime-app-tracking-race

This summary flags known signatures only. Confirm each finding with the runbook before changing policy.
```

Status is one of:

- `HEALTHY / NO KNOWN SIGNATURES MATCHED`: data was collected and none of the six signatures matched.
- `ATTENTION / n KNOWN SIGNATURE(S) MATCHED`: work the findings top to bottom (High first).
- `INCONCLUSIVE / NO ESP LOGS, REGISTRY OR EVENT DATA FOUND`: the collector could not read the sources. See the runbook.

## What the collector reads

| Source | Saved as |
| --- | --- |
| `C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\*.log` (copied with shared read, IME keeps running) | `IME-Logs\` |
| `HKLM\SOFTWARE\Microsoft\Windows\Autopilot\EnrollmentStatusTracking` | `registry\EnrollmentStatusTracking.txt` |
| `HKLM\SOFTWARE\Microsoft\EnterpriseDesktopAppManagement` (LOB MSI state) | `registry\EnterpriseDesktopAppManagement.txt` |
| `HKLM\SOFTWARE\Microsoft\OfficeCSP` | `registry\OfficeCSP.txt` |
| `HKLM\SOFTWARE\Microsoft\Provisioning\Diagnostics\Autopilot` | `registry\ProvisioningDiagnosticsAutopilot.txt` |
| `HKLM\SOFTWARE\Microsoft\IntuneManagementExtension\Win32Apps`, `HKLM\SOFTWARE\Microsoft\Enrollments` | `registry\*.txt` |
| MDM, ModernDeployment (Autopilot), Provisioning, AAD, AppLocker MSI and Script, and Application (MsiInstaller) event logs | `events\*.txt` |
| Autopilot profile JSON files under `C:\Windows\ServiceState` and `C:\Windows\Provisioning` | `autopilot\` |
| `MdmDiagnosticsTool.exe -area Autopilot;DeviceEnrollment;DeviceProvisioning;TPM -cab` | `mdmdiag\MDMDiag.cab` |
| OS build, model, manufacturer, elevation | `device-info.json` |

Every source is optional. A missing source (for example no IME logs because the device failed before the IME was installed) is recorded in `collector-manifest.json` and in the summary's "Collection notes", and the run continues.

Registry exports use one line per value: `HKLM\Path\To\Key :: ValueName = Data (Kind)`. Binary values are recorded by size only.

## Read-only guarantee

`Invoke-ESPTriage.ps1` only reads logs, registry values and event logs. It writes nothing outside the staging folder and the `.zip` under `-OutputPath`. It never changes registry values, restarts services, installs modules or alters enrollment. The test suite enforces this with a static check that fails on any state-changing cmdlet, registry write method or write-mode `OpenSubKey`.

`Get-AutopilotDiagnosticsCommunity` is detected with `Get-Command` only. It is never installed, downloaded or bundled. Its output is captured only when it is already present **and** you pass `-IncludeCommunityDiagnostics`.

## Privacy

A real bundle contains the computer name, tenant domain, Autopilot profile name, user names in some logs and app names. Treat it like any other device log bundle. The fixtures and samples in this repository are anonymized (Contoso names, zeroed IDs).

## Docs

Runbooks:

- [docs/L1-DECISION-TREE.md](docs/L1-DECISION-TREE.md): start-here flow, then one section per signature with verification steps, fixes (marked L1 or L2) and escalation criteria, plus an error code table.
- [docs/ESP-DESIGN-CHECKLIST.md](docs/ESP-DESIGN-CHECKLIST.md): preventive ESP design checks (Win32 vs LOB, Microsoft 365 Apps, Company Portal, timeouts, certificates).

Troubleshooting walkthroughs:

- [docs/guides/01-lob-msi-win32-conflict.md](docs/guides/01-lob-msi-win32-conflict.md): stuck LOB MSI, LOB/Win32 conflict and MSI `1618` collisions during Device ESP.
- [docs/guides/02-autopilot-profile-timeout.md](docs/guides/02-autopilot-profile-timeout.md): Autopilot profile assignment problems and ESP timeout hangs (MdmDiagnosticsTool, EnrollmentStatusTracking, blocking app audit, timeout settings).
- [docs/guides/03-office-csp-managed-installer-hang.md](docs/guides/03-office-csp-managed-installer-hang.md): Office CSP / Microsoft 365 Apps `0x81036502` timeouts, moving Office to Win32, and managed installer / IME tracking races.

## Repository layout

```text
src/       Invoke-ESPTriage.ps1, Test-ESPFailurePatterns.ps1, patterns.json
docs/      L1 decision tree, ESP design checklist
samples/   Real analyzer output from fixture 08
tests/     Pester v5 suite and 11 anonymized fixtures
```

## Running the tests

```powershell
Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser
Invoke-Pester ./tests/ESPTriage.Tests.ps1 -Output Detailed
```

The suite validates `patterns.json`, runs the analyzer against all 11 fixtures (one per signature, one healthy, one multi-failure, plus corrupted IME logs, empty and localized event logs, and a multi-user ESP tree), checks output files, zip and loose-log input, runs the collector on a machine with no ESP data, and parses every script to confirm zero parse errors and no PowerShell 7-only syntax (ternary, `??`, `&&`/`||`, null-conditional, `-AsHashtable`, `-Parallel`).

## Maintained pack (coming)

A maintained edition with signatures re-tested every month against current IME and Windows builds, more patterns, and printable runbooks is planned. If that would be useful to you, comment or react on the waitlist discussion: https://github.com/zombiebobc/esp-triage-kit/discussions/1

## License

MIT. See [LICENSE](LICENSE). Not affiliated with or endorsed by Microsoft. Microsoft, Windows, Intune and Autopilot are trademarks of Microsoft Corporation.
