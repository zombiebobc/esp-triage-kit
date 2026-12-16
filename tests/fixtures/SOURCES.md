# Public log sources used to check uncertain signature rules

Checked 2026-12-06 against publicly posted real log lines. Fixture lines that
are not listed here are still synthetic lab examples.

## ESP-001-R2 (Event 1924 / EnterpriseDesktopAppManagement)

Real Event 1924 wording (Error), from r/Intune (IME MSI in this example; the
message template is the same for other MSIs). Current regex matches via "fail".

    EnterpriseDesktopAppManagement CSP: An application install has failed. Examine the MSI log (C:\Windows\system32\config\systemprofile\AppData\Local\mdm\{{4b98f256-eea3-4fd3-b290-9989334bae0e}}.log) for more details. Install command: ("C:\Windows\system32\msiexec.exe" /quiet /l*v "C:\Windows\system32\config\systemprofile\AppData\Local\mdm\{{4b98f256-eea3-4fd3-b290-9989334bae0e}}.log" /qn /i "C:\Windows\system32\config\systemprofile\AppData\Local\mdm\{2DC8B96B-67CC-4966-A0D6-CF0801C36A05}.msi" ), MSI ProductCode: {{4b98f256-eea3-4fd3-b290-9989334bae0e}}, User SID: (S-0-0-00-0000000000-0000000000-000000000-000), Result: (Fatal error during installation.).

Source: https://www.reddit.com/r/Intune/comments/rd98ni/duplicated_instance_of_microsoft_intune/

Related timeout Warning (event ID not stated in the source). The 2026.12.2
regex also matches "exceeded the expected run time". The kit fixture line
"An application install has timed out" was not found in a public paste.

    EnterpriseDesktopAppManagement CSP: An application installation action has exceeded the expected run time. ... MSI ProductCode: {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} ...

Source: https://kb.omnissa.com/s/article/87801

Event 1922 success wording (same template family) was confirmed here:

    EnterpriseDesktopAppManagement CSP: An application install has succeeded. MSI ProductCode: {D3BC954F-D661-474C-B367-30EB6E56542E}, User SID: (S-0-0-00-0000000000-0000000000-000000000-000), Result: (The operation completed successfully.).

Source: https://www.anoopcnair.com/windows-10-intune-app-deployment-support-help-2/

## ESP-004-R2 (EnrollmentStatusTracking ... Tracking\OfficeCSP\{guid})

No public paste of this registry path was found. Do not treat the fixture
path as confirmed. Public tools track Office CSP via:

- HKLM\SOFTWARE\Microsoft\OfficeCSP\{guid} Status / FinalStatus
  (see ESP-004-R1; documented by Office CSP and admin blogs)
- ESPTrackingInfo\Diagnostics values named ./Vendor/MSFT/Office/Installation/{guid}
  with 0/1 processed flags, not InstallationState = 4

Sources checked include Microsoft Learn EnrollmentStatusTracking / ESP
troubleshooting, Get-AutopilotDiagnosticsCommunity, and call4cloud.

## ESP-005-R2 (managed installer not yet applied)

The kit's original "Managed installer policy is not yet applied on this
device" line was not found in a public paste. Real AppWorkload wording:

    [Win32App] Managed installer opt-in is enabled, but the policy has not been set on this client, app will not be downloaded until the policy is processed. PolicyId: 503c19e8-32ca-40e3-995b-a330abc9534f

Source: https://www.reddit.com/r/Intune/comments/1jee0jf/managed_installer_and_autopilot/

The same sentence also appears in:

- https://www.reddit.com/r/Intune/comments/1bn520k/managed_installer_intune_management_extension_for/
  (comment dated 2025-01-08, PolicyId dbbbc081-549f-4933-9fec-a569cc74628b)
- https://lethsinspire.com/application-control-for-business-can-break-autopilot-user-esp-in-specific/
  (from an MdmDiagReport; also documents "Did not find managed installer policy"
  and "Pending Managed Installer enforcement" / InProgressPendingManagedInstaller)

The 05-managed-installer-race AppWorkload.log fixture includes the r/Intune
1jee0jf line above.
