# Guide 01: Stuck LOB MSI, Win32 conflict and MSI 1618 during Device ESP

Kit signatures: **ESP-001** (LOB MSI mixed into ESP), **ESP-002** (MSI 1618 collision). Runbook sections: [ESP-001](../L1-DECISION-TREE.md#esp-001-lob-msi-mixed-into-esp), [ESP-002](../L1-DECISION-TREE.md#esp-002-msi-1618-install-collision-or-company-portal-0x80244007).

## Symptoms

- Device ESP sits on **Apps (Identifying)** or **Apps (2 of 3 installed)** until it times out.
- The ESP error page shows a generic app failure, often `0x81036502`.
- In the portal, one app shows *Installing* forever, or a Win32 app fails with exit code `1618`.
- Re-running Autopilot on the same hardware fails at the same point.

## Evidence to look for

Run the collector (`Invoke-ESPTriage.ps1`) from Shift+F10, then check these in the bundle.

**1. LOB MSI state** in `registry/EnterpriseDesktopAppManagement.txt`:

```text
HKLM\SOFTWARE\Microsoft\EnterpriseDesktopAppManagement\S-0-0-00-0000000000-0000000000-000000000-000\MSI\{6F2D1A4E-...} :: CurrentDownloadUrl = https://.../ContosoTimeClient-4.2.0.msi (String)
HKLM\SOFTWARE\Microsoft\EnterpriseDesktopAppManagement\S-0-0-00-0000000000-0000000000-000000000-000\MSI\{6F2D1A4E-...} :: Status = 50 (DWord)
```

`Status 70` is done. `50` (enforcement in progress), `55` (pending retry) or `60` (failed) during a stuck ESP is the smoking gun. The `S-0-0-00-...` SID is device context. A real user SID (`S-1-12-1-...`) means the app is targeted to users. The key for `IntuneWindowsAgent.msi` is the IME itself. Ignore it.

**2. MDM events** in `events/DeviceManagement-Enterprise-Diagnostics-Provider-Admin.txt`: an `EnterpriseDesktopAppManagement` install that started and then timed out or failed for the same product code.

**3. The collision** in `IME-Logs/AppWorkload.log` and `events/Application-MsiInstaller.txt`:

```text
[Win32App][ExecutionManager] lpExitCode 1618
... MsiInstaller | Beginning a Windows Installer transaction: \\fs01.contoso.local\gpo-software\ContosoPrinterAgent.msi
... MsiInstaller | ... Installation success or error status: 1618.
```

The transaction start (event `1040`) a few seconds before the `1618` tells you who held the installer. A UNC path usually means a GPO software install. A product code that matches a LOB app means the LOB/Win32 overlap.

## Why mixing LOB and Win32 breaks ESP

LOB MSI apps are installed by the MDM stack through the EnterpriseDesktopAppManagement CSP. Win32 apps are installed by the Intune Management Extension. Both end up in Windows Installer, which runs one install at a time. During Device ESP, both channels start at once:

- Whichever starts second gets `1618` (another installation is in progress).
- The IME retries its app. The LOB channel has weaker retry and status reporting, so the LOB app can sit at `Status 50` while the ESP keeps waiting for it.
- Microsoft's own guidance is to avoid mixing LOB and Win32 apps during Autopilot for this reason.

GPO software installation on hybrid-joined devices adds a third installer to the same race.

## Fix, step by step

1. **Confirm the app type.** Intune admin center, **Apps > Windows**, open the stuck app. App type *Windows MSI line-of-business app* confirms ESP-001.
2. **Repackage as Win32 (L2).**
   - `IntuneWinAppUtil.exe -c <source folder> -s ContosoTimeClient-4.2.0.msi -o <output folder>`
   - Install: `msiexec /i "ContosoTimeClient-4.2.0.msi" /qn /norestart`
   - Uninstall: `msiexec /x {ProductCode} /qn /norestart`
   - Detection: *MSI*, product code from the original LOB app.
   - Return codes: keep the defaults, especially `1618 = Retry` and `3010 = Soft reboot`.
3. **Swap assignments.** Assign the Win32 version to the same group, then remove the assignment from the LOB version. Do not leave both assigned.
4. **Fix the ESP blocking list.** In the ESP profile, replace the LOB app with the Win32 version (or remove it if it does not need to block).
5. **Remove other installers from the ESP window.** For hybrid devices, scope GPO software installation away from the Autopilot OU. Check that no Win32 app launches a second MSI in the background after it exits.
6. **Check every Win32 app still has `1618 = Retry`.** Apps imported from old tenants sometimes had it deleted.

## Verify

1. Reset one test device and run Autopilot end to end.
2. Run the collector after the desktop loads. Expected: `Status: HEALTHY / NO KNOWN SIGNATURES MATCHED`.
3. In `registry/EnterpriseDesktopAppManagement.txt`, only the `IntuneWindowsAgent.msi` key should remain (no LOB product keys).
4. In `AppWorkload.log`, the app shows `lpExitCode 0` and `detection state: Detected`.
5. Record the old app ID, the new app ID and the test result in the change ticket before rolling out.
