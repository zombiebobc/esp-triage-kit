# Sources for the public-shape sanitizer fixtures

Built 2026-12-16. Every identifier in tests/public-shape is made up (fake device names,
serials, users, tenant, SIDs, MACs; IPv4 addresses are made up, and the IPv6 address
uses the 2001:db8 documentation prefix). No real personal data.

The fixtures reuse the esp-triage-kit synthetic fixture layout (read-only copy) and add
log lines whose WORDING comes from publicly posted real logs. Only wording is copied.

## R1-lob-msi-1924 (kit fixture 01 as base)

- Event 1924 real wording "An application install has failed. Examine the MSI log (...) for
  more details. Install command: (...) MSI ProductCode: {...}, User SID: (...), Result:
  (Fatal error during installation.)." The public paste masks the SID as S-0-0-00-...; the
  fixture puts a made-up user SID S-1-5-21-... there to test user-context installs.
  Source: https://www.reddit.com/r/Intune/comments/rd98ni/duplicated_instance_of_microsoft_intune/
  (listed in ../../tests/fixtures/SOURCES.md)
- Event 813 "MDM PolicyManager: Set policy int, Policy: (AllowTelemetry) ..." template
  family, from the DeviceManagement-Enterprise-Diagnostics-Provider event format.
- IME line "Processing policy with id = ... for user = <guid>" follows the kit fixture
  IntuneManagementExtension.log template, with a made-up non-zero user object ID.

## R2-m365-timeout (kit fixture 04 as base)

- MDM diagnostic package layout: MDMDiagReport_RegistryDump.Reg is part of the cab produced
  by "Collect diagnostics" (Microsoft Learn, Collect MDM logs):
  https://learn.microsoft.com/en-us/windows/client-management/mdm-collect-logs
  https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/understand-troubleshoot-esp
  The .reg export is written as UTF-16 LE with BOM, as reg.exe exports are.
- User SID subkey under EnrollmentStatusTracking (S-1-12-1-... is the Entra ID user SID form)
  is described in the ESP troubleshooting article above.

## R3-managed-installer (kit fixture 05 as base)

- "[Win32App] Managed installer opt-in is enabled, but the policy has not been set on this
  client, app will not be downloaded until the policy is processed. PolicyId: ..."
  Source: https://www.reddit.com/r/Intune/comments/1jee0jf/managed_installer_and_autopilot/
- "Did not find managed installer policy" and "Pending Managed Installer enforcement":
  https://lethsinspire.com/application-control-for-business-can-break-autopilot-user-esp-in-specific/
- Event 1922 success wording:
  https://www.anoopcnair.com/windows-10-intune-app-deployment-support-help-2/
- Event XML export (<Event><System><Computer>...) is the standard Windows event XML schema.

## Planted identifier formats

Listed in tests/planted-identifiers.json. Includes device name, serial (device-info and BIOS
SystemSerialNumber in .reg), tenant domain and tenant ID (.reg "Name"="value" form and XML),
UPN, DOMAIN\user, AzureAD\user, user and Entra SIDs, Entra user object ID, IPv4, IPv6,
MAC with dashes and bare 12-hex, Wi-Fi SSID, per-user folder names, and a device named
after its serial.
