# Guide 02: Autopilot profile assignment and ESP timeout hangs

Kit signatures: usually **no single signature** (status `HEALTHY` while the ESP still failed) or **ESP-002** for Company Portal. Runbook section: [No signature matched](../L1-DECISION-TREE.md#no-signature-matched).

## Symptoms

- OOBE shows the generic Windows setup screens (region, keyboard, account type) instead of the company sign-in page. The Autopilot profile did not apply.
- Or the company sign-in works, then the ESP runs until *Installation is taking longer than expected* or the timeout error.
- The ESP counter stops moving at the same step every time.

## Step 1: did the Autopilot profile apply?

In `registry/ProvisioningDiagnosticsAutopilot.txt` from the bundle:

```text
HKLM\SOFTWARE\Microsoft\Provisioning\Diagnostics\Autopilot :: CloudAssignedTenantDomain = contoso.onmicrosoft.com (String)
HKLM\SOFTWARE\Microsoft\Provisioning\Diagnostics\Autopilot :: DeploymentProfileName = Autopilot - User Driven - Standard (String)
```

- **Values present:** the profile applied. Go to Step 2.
- **Key missing or tenant empty:** the device did not receive a profile. Check in the Intune admin center:
  1. **Devices > Enrollment > Windows > Devices** (Windows Autopilot devices). Search the serial number. It must be listed, with **Profile status: Assigned**.
  2. The device must be a member of the group the profile is assigned to. Dynamic groups based on `ZTDId` or group tag can take 15 minutes or more to update after import.
  3. If it was just imported or the group changed, wait, then reset the device and start OOBE again. A device that already passed the network screen will not re-download the profile.
- `autopilot/AutopilotDDSZTDFile.json` in the bundle is the downloaded profile. If it exists, compare its tenant and settings with what you expect.

For deeper detail, open `mdmdiag/MDMDiag.cab` (created by `MdmDiagnosticsTool.exe -area Autopilot;DeviceEnrollment;DeviceProvisioning;TPM -cab`). It contains the Autopilot ETL, the `MDMDiagReport.html` page and TPM details. TPM attestation errors in that report point to self-deploying or pre-provisioning failures, which are a separate problem from app timeouts.

## Step 2: what is the ESP waiting on?

Open `registry/EnrollmentStatusTracking.txt`:

```text
...\EnrollmentStatusTracking\Device\Setup\Apps\Tracking\Sidecar\Win32App_<appId>_1 :: InstallationState = 2 (DWord)
```

`InstallationState`: `1` not started, `2` in progress, `3` completed, `4` error.

- Anything at `2` or `1` when the ESP gave up is what it was waiting on. Match the app ID with `IME-Logs/AppWorkload.log` to get the app name and the last thing the IME did for it.
- A user SID key (`...\EnrollmentStatusTracking\S-1-12-1-...\Setup\...`) is the **user** ESP phase. Device entries at `3` and user entries at `2` mean the device phase passed and the user phase stalled.
- `ESPTrackingInfo\Diagnostics\ExpectedPolicies` and `ExpectedSCEPCerts` show policies and certificates the ESP tracks. A certificate entry that never completes points to ESP-006.

## Step 3: audit the blocking app list

Intune admin center, **Devices > Enrollment > Windows > Enrollment Status Page**, open the profile assigned to the device group:

- **Block device use until these required apps are installed if they are assigned to the user/device.** If it says *All*, every required app blocks. Change it to *Selected* and pick only what must exist before first sign-in (security agent, VPN, core apps). Three to six apps is a realistic target.
- Every selected app must actually be assigned as **Required** to the device or user. An app on the list that is not assigned to the device can leave the ESP waiting.
- **Company Portal out of the blocking list.** It is a Store app and depends on Store availability. If it fails with `0x80244007` (ESP-002) the whole ESP fails for an app nobody needs during setup.
- Microsoft 365 Apps on the list adds a large download. See [Guide 03](03-office-csp-managed-installer-hang.md).

## Step 4: realistic timeout settings

In the same ESP profile:

| Setting | Realistic value |
| --- | --- |
| Show an error when installation takes longer than specified number of minutes | 60 for most sites, 90 to 120 for slow links or large blocking apps |
| Allow users to reset device if installation error occurs | Yes for pilot groups |
| Allow users to use device if installation error occurs | No for production (or Yes only for pilots while tuning) |
| Turn on log collection and diagnostics page for end users | Yes |

Raising the timeout hides problems if a blocking app is broken. Fix broken apps first, then size the timeout from real install times: in `AppWorkload.log`, compare the first `Processing ... apps in Device ESP phase` line with the last app completion line.

## Fix, step by step

1. Confirm the profile applied (Step 1). Fix group membership or profile assignment first if it did not.
2. Identify the waiting item (Step 2). If the kit flagged a signature, follow that runbook section.
3. Cut the blocking list to selected required apps, and remove Company Portal from it.
4. Set the timeout from measured install time plus margin (Step 4).
5. Save the profile, reset one test device, run Autopilot.

## Verify

1. The test device reaches the desktop inside the timeout.
2. The collector reports `HEALTHY / NO KNOWN SIGNATURES MATCHED`.
3. Every `InstallationState` in `registry/EnrollmentStatusTracking.txt` is `3`.
4. Record the old and new blocking list and timeout in the change ticket.
