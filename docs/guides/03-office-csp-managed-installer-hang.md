# Guide 03: Office CSP / Microsoft 365 Apps timeout (0x81036502) and IME tracking races

Kit signatures: **ESP-004** (Microsoft 365 Apps timeout), **ESP-005** (managed installer or IME app-tracking race). Runbook sections: [ESP-004](../L1-DECISION-TREE.md#esp-004-microsoft-365-apps-click-to-run-timeout-during-esp), [ESP-005](../L1-DECISION-TREE.md#esp-005-managed-installer-or-ime-app-tracking-race).

## Symptoms

- ESP fails with `0x81036502` while Microsoft 365 Apps is in the blocking list.
- Office appears on the desktop a while after the ESP already failed.
- Other apps show *Waiting for install status* in the portal, or the ESP waits on a Win32 app the IME is not installing.

## Part A: Office CSP timeout

### Evidence

`registry/OfficeCSP.txt`:

```text
HKLM\SOFTWARE\Microsoft\OfficeCSP\{2F3E4D5C-...} :: ProductName = Microsoft 365 Apps for enterprise (O365ProPlusRetail) (String)
HKLM\SOFTWARE\Microsoft\OfficeCSP\{2F3E4D5C-...} :: Status = 1460 (DWord)
```

`997` = still installing when the ESP gave up. `1460` = ran out of time. `1603` or `17000` to `17006` = Click-to-Run engine errors. An `InstallationState = 4` on an Office key in `registry/EnrollmentStatusTracking.txt`, or an MDM event with `CSP Name: (Office)` and `Result: (0x81036502)`, confirms ESP-004.

For the Click-to-Run side, the newest log in `C:\Windows\Temp` named after the computer plus a timestamp has the download and install detail.

### Why the Office CSP hangs during ESP

- The built-in *Microsoft 365 Apps (Windows 10 and later)* app type installs through the Office CSP. The device downloads around 2 to 3 GB from the Office CDN during ESP, while every other blocking app competes for the same link.
- The Office CSP reports a single status. The ESP cannot see progress, only "not done yet", until the timeout.
- A second Office assignment (different channel, architecture or language set) or a leftover Office install on the image makes Click-to-Run stop and reconfigure.
- SSL inspection or a proxy on the build network that breaks the Office CDN causes slow failures, not fast ones.

### Fix: switch Microsoft 365 Apps to Win32 packaging

1. Download the Office Deployment Tool and create `configuration.xml` (for example at config.office.com): one channel, `x64`, the languages you need, `<Display Level="None" AcceptEULA="TRUE" />`, and `<RemoveMSI />` if older MSI Office may exist.
2. Package `setup.exe` + `configuration.xml` with `IntuneWinAppUtil.exe`.
3. Install command: `setup.exe /configure configuration.xml`. Uninstall: `setup.exe /configure uninstall.xml` (a second XML with `<Remove All="TRUE" />`).
4. Detection: registry `HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration`, value `ProductReleaseIds` contains `O365ProPlusRetail` (or file `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE` exists).
5. Unassign the built-in Microsoft 365 Apps app from the same devices. Only one Office assignment per device.
6. Either keep Office off the ESP blocking list (installs after the desktop loads, the most reliable option), or keep it on and set the ESP timeout to at least 60 minutes, more for slow sites.

## Part B: managed installer and IME tracking race

### Evidence

`IME-Logs/AppWorkload.log` and `IME-Logs/IntuneManagementExtension.log`:

```text
[Win32App] Managed installer opt-in is enabled, but the policy has not been set on this client, app will not be downloaded until the policy is processed. PolicyId: ...
[ManagedInstallerSync] Did not find managed installer policy
[Win32App][DownloadActionHandler] Pending Managed Installer enforcement. App will be processed again after managed installer is enabled.
[Win32App][GRSManager] App with id: a1d0c3e5-... is not expired, will be skipped. ...
... reporting state: Waiting for install status ...
```

### What is happening

- When the **managed installer** policy (Endpoint security > App Control for Business) is turned on, the IME has to be set up as a managed installer before app installs are tagged. Apps evaluated before that finishes can fail or need a retry.
- When a Win32 app fails, the IME records it in the Global Retry Schedule (GRS). Until the retry window expires, the app is skipped with `not expired, will be skipped`. A fix you push in the meantime does not apply yet, so the ESP keeps waiting.
- The portal shows *Waiting for install status* until the IME reports a result for that app.

### Fix, step by step

1. **Find the first failure.** In `AppWorkload.log`, search the skipped app ID and go to its first failure above the GRS line. Fix that root cause first (it is often ESP-002 or ESP-003).
2. **Let one check-in finish.** If the ESP has not timed out, give the IME up to 60 minutes. Many races clear on the next cycle.
3. **Clear the stuck state on a test device (L2, manual).** The kit never changes device state. A tech can:
   - Restart the *Microsoft Intune Management Extension* service.
   - Trigger a sync: **Settings > Accounts > Access work or school > (account) > Info > Sync**.
   - If the app still shows skipped after a reboot and a sync, the device is waiting on the GRS window. Re-provisioning the test device is the clean option. Editing IME registry state by hand is unsupported and can make reporting worse.
4. **Change the design.** Do not enable or change the managed installer policy during an active Autopilot wave. Keep the blocking app list short so a single retry does not push the ESP past its timeout.

## Verify

1. Reset one test device and run Autopilot.
2. Collector result: `HEALTHY / NO KNOWN SIGNATURES MATCHED`.
3. `registry/OfficeCSP.txt` is empty (Win32 Office) or shows `Status = 0`. The Office Win32 app shows `detection state: Detected` in `AppWorkload.log`.
4. No `GRSManager ... will be skipped` lines for blocking apps in `AppWorkload.log`.
5. Record the new Office package version, the configuration XML and the test result in the change ticket.
