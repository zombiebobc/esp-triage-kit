# ESP Triage: L1/L2 Decision Tree

Use this runbook with `triage-summary.txt` from `Invoke-ESPTriage.ps1`. Each finding in the summary has a `Runbook:` link that lands on the matching section below.

Who does what:

- **L1** collects the bundle, reads the summary, runs the verification steps, records evidence in the ticket, and applies fixes marked **L1**.
- **L2** (Intune admin rights) changes app, ESP or certificate configuration. Steps marked **L2** need those rights.
- Never change tenant-wide policy based on one device. Confirm the pattern on a second device or in the Intune admin center first.

## Start here

```text
ESP failed or stuck?
 |
 +-- 1. Can you reach Shift+F10 (or sign in as an admin)?
 |      No  -> Reset the device, retry once, then collect on the second failure.
 |      Yes -> Run Invoke-ESPTriage.ps1 (see README quickstart).
 |
 +-- 2. Open triage-summary.txt.
 |      Status: INCONCLUSIVE -> section "No signature matched" (collection problem first).
 |      Status: HEALTHY      -> section "No signature matched".
 |      Status: ATTENTION    -> work findings top to bottom (High first).
 |
 +-- 3. For each finding: Verify -> Fix -> Re-test on ONE device -> Record in ticket.
 |
 +-- 4. Escalate when the "Escalate when" line in the finding is true,
        or the same device fails twice after the fix.
```

Record in every ticket: device serial or name, Autopilot profile name, ESP profile name, the finding IDs, the evidence lines from the summary, what you changed, and the re-test result.

## ESP-001: LOB MSI mixed into ESP

**Symptom.** Device ESP sits on "Apps (Identifying)" or "Apps (x of y installed)" and times out. An app deployed as a *Windows MSI line-of-business app* never reports done.

**What the kit matched.** A product key under `HKLM\SOFTWARE\Microsoft\EnterpriseDesktopAppManagement\<SID>\MSI\{ProductCode}` with `Status` other than `70` (Enforcement Completed), or an MDM event showing an EnterpriseDesktopAppManagement install that failed or timed out. The IME agent MSI (`IntuneWindowsAgent.msi`) is ignored.

Status values you will see: `10` Initialized, `20` Download in progress, `25` Pending download retry, `30` Download failed, `40` Download completed, `48` Pending user session, `50` Enforcement in progress, `55` Pending enforcement retry, `60` Enforcement failed, `70` Enforcement completed.

**Verify (L1).**
1. In the summary evidence, note the `CurrentDownloadUrl` file name. That is the stuck MSI.
2. Intune admin center, **Apps > Windows**, search the app name. Confirm **App type** is *Windows MSI line-of-business app*.
3. **Devices > Enrollment > Windows > Enrollment Status Page**, open the ESP profile assigned to the device. Under **Block device use until these required apps are installed**, check whether the LOB app is listed or whether "All" is selected.
4. Check whether the same ESP also installs Win32 apps. Mixing LOB MSI and Win32 apps during Autopilot is a known cause of install failures because both use the Windows Installer / TrustedInstaller path.

**Fix.**
- **L2:** Repackage the MSI as a Win32 app with `IntuneWinAppUtil.exe`. Install command `msiexec /i "App.msi" /qn /norestart`, uninstall `msiexec /x {ProductCode} /qn`, detection rule *MSI* with the product code. Assign the Win32 version, unassign the LOB version.
- **L2:** Until repackaged, remove the LOB app from the ESP blocking list so it installs after the desktop loads.
- **L1:** Reset and re-provision one test device after the change.

**Escalate when.** The app is already Win32 and still stalls, or the app owner cannot supply a silent MSI.

## ESP-002: MSI 1618 install collision or Company Portal 0x80244007

**Symptom.** A Win32 app fails or retries during ESP with exit code `1618`, or Company Portal / a Store app fails with `0x80244007` or `0x8024401c`.

**What the kit matched.** `lpExitCode 1618` in `AppWorkload.log`, `Installation success or error status: 1618` in the Application log (source MsiInstaller), or `0x80244007` / `0x8024401c` in IME logs or events.

`1618` = ERROR_INSTALL_ALREADY_RUNNING (another MSI install held the Windows Installer mutex). `0x80244007` = Windows Update / Store SOAP fault. `0x8024401c` = HTTP request timeout.

**Verify (L1).**
1. In `events/Application-MsiInstaller.txt`, look at the minutes just before the 1618: event `1040` (transaction start) shows which other MSI was running. A UNC path such as `\\server\share\app.msi` points to a GPO software install.
2. In the Win32 app in Intune, open **Properties > Program > Return codes**. Confirm `1618` is still listed as **Retry** (it is in the defaults; someone may have removed it).
3. For `0x80244007` / `0x8024401c`: check the build network for a proxy or SSL inspection on Microsoft Store / Delivery Optimization endpoints, and confirm the device clock is correct.

**Fix.**
- **L2:** Stop GPO software installation and any LOB MSI from running during ESP (hybrid-joined devices: scope the GPO away from the Autopilot OU, or move the app to Intune Win32).
- **L2:** Restore `1618 = Retry` in the app return codes if it was removed.
- **L2:** Remove Company Portal from the ESP blocking list. Deploy it as *Microsoft Store app (new)* with no ESP dependency.
- **L1:** Re-test on one device from the same network.

**Escalate when.** 1618 repeats with no other installer running in the logs, or Store downloads fail on every device in the same site (network team).

## ESP-003: Win32 detection rule failure (0x87d1041c)

**Symptom.** The app installed, the installer exited `0` or `3010`, but Intune reports *The application was not detected after installation completed successfully* (`0x87D1041C`, decimal `-2016345060`). The ESP counts it as failed.

**What the kit matched.** `0x87D1041C`, `-2016345060` or the detection message in IME logs.

**Verify (L1/L2).**
1. From the evidence line, copy the app ID. In `AppWorkload.log`, find the line for that ID that says `Detection for policy with id ... detection state: NotDetected`.
2. Intune admin center, open the app, **Properties > Detection rules**, write down the rule type and exact value.
3. On the device (or a test VM) check the rule by hand:
   - *File rule:* `Test-Path "C:\Program Files\Vendor\App\app.exe"`. Check `Program Files` vs `Program Files (x86)` and the **Associated with a 32-bit app on 64-bit clients** toggle.
   - *Registry rule:* check both `HKLM:\SOFTWARE\...` and `HKLM:\SOFTWARE\WOW6432Node\...`.
   - *MSI rule:* `Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* | Where-Object DisplayName -like '*App*' | Select DisplayName, DisplayVersion, PSChildName`. The product code often changes with every vendor version.
   - *Version comparisons:* the installed version string must compare the way the rule expects (for example `4.2.0.1` vs `4.2`).
   - *Custom script:* the script must write something to STDOUT **and** exit `0` when detected.
4. Check the install context. A per-user installer run in **System** context installs into the wrong profile, so detection fails.

**Fix.**
- **L2:** Correct the detection rule, upload it as a new app revision, re-test on one device.
- **L1:** Record the corrected rule and the version you tested in the ticket.

**Escalate when.** The rule is verified by hand on a test device and the app still reports `0x87D1041C`.

## ESP-004: Microsoft 365 Apps (Click-to-Run) timeout during ESP

**Symptom.** ESP times out while Microsoft 365 Apps is installing, or the Office CSP reports an error. Often shows `0x81036502` on the ESP screen.

**What the kit matched.** An `HKLM\SOFTWARE\Microsoft\OfficeCSP\{guid}` key with `Status` in progress (`997`), timeout (`1460`), or failure (`1603`, `17000` to `17006`), an ESP tracking entry for Office in `InstallationState 4`, or `0x81036502` / timeout lines that mention Office.

**Verify (L1).**
1. Note the Office CSP `Status` from the evidence. `997` means still installing when the ESP gave up. `1460` means it ran out of time. `17xxx` are Click-to-Run engine errors.
2. On the device, open the newest Click-to-Run log in `C:\Windows\Temp` (file name is the computer name plus a timestamp) and search for `error`.
3. Check the ESP profile **Show an error when installation takes longer than specified number of minutes**. Under 60 minutes is too short for Office over a slow link.
4. Confirm the build network can reach the Office CDN (`officecdn.microsoft.com`) without SSL inspection.

**Fix.**
- **L2:** Raise the ESP timeout to at least 60 minutes.
- **L2:** Deploy Microsoft 365 Apps as a Win32 app (setup.exe plus a configuration XML) instead of the built-in Office app type, or take it off the blocking list so it installs after the desktop loads.
- **L2:** Keep only one Office deployment assigned to the device (two Office assignments with different channels or architectures fight each other).

**Escalate when.** Office installs fine outside ESP but always times out inside it, or the same `17xxx` code shows on every device.

## ESP-005: Managed installer or IME app-tracking race

**Symptom.** Apps show *Waiting for install status* in the portal, the ESP waits on an app that the IME is not actively installing, or `AppWorkload.log` shows apps skipped by the Global Retry Schedule (GRS).

**What the kit matched.** `[GRSManager] ... not expired, will be skipped`, AppWorkload lines such as `Managed installer opt-in is enabled, but the policy has not been set on this client`, or *Waiting for install status* in IME logs.

**Verify (L1).**
1. In `AppWorkload.log`, find the first failure for the skipped app ID (before the GRS line). That first failure is the real cause. If it matches another ESP pattern, work that one first.
2. Check whether **Endpoint security > App Control for Business > Managed installer** is enabled for the tenant, and whether it was enabled recently.
3. Check the time between the IME agent install and the first app evaluation in `IntuneManagementExtension.log`. A race usually shows the app evaluated within seconds of the IME starting.

**Fix.**
- **L1:** If the ESP has not timed out, wait for the next IME check-in (up to 60 minutes). GRS holds a failed app for a retry window, so a fix pushed now will not apply until that window expires.
- **L2:** Restart the *Microsoft Intune Management Extension* service on the device and trigger a sync from **Settings > Accounts > Access work or school > Info > Sync**. (A manual tech action. The kit itself never restarts services.)
- **L2:** Keep the blocking app list short, and do not turn on the managed installer policy during a production Autopilot wave.

**Escalate when.** The same app stays skipped by GRS for more than 24 hours, or *Waiting for install status* persists across reboots.

## ESP-006: Certificate Connector, SCEP or PKCS profile failure

**Symptom.** Device ESP stalls on "Certificates" or "Security policies", or Wi-Fi / VPN profiles that depend on a certificate fail. Event errors on `ClientCertificateInstall`.

**What the kit matched.** `ClientCertificateInstall`, `SCEP`, `PKCS`, `NDES` or Certificate Connector lines with `0x80072ee2` (timeout), `0x80072efd` (cannot connect), `0x8018002b`, or *failed*.

**Verify (L1).**
1. From the evidence `CSP URI`, note the profile name (for example `.../SCEP/ModelName_ContosoWiFi/...`).
2. Intune admin center, **Tenant administration > Connectors and tokens > Certificate connectors**. Status must be *Active* with a recent last sync.
3. For SCEP: from a browser on the same network, open `https://<NDES-URL>/certsrv/mscep/mscep.dll`. An HTTP 403 page or the SCEP page means it is reachable. A timeout matches `0x80072ee2`.
4. Confirm the **Trusted certificate** profile for the root CA is assigned to the same group (device vs user) as the SCEP/PKCS profile.

**Fix.**
- **L2 / server owner:** Restart or renew the Intune Certificate Connector on its server, confirm the NDES app pool is running, confirm the CA is online.
- **L2:** Fix group targeting so the trusted root and SCEP/PKCS profiles land on the same object type.
- **L1:** Re-test one device after the connector shows Active.

**Escalate when.** The connector shows Active but every device fails the same profile, or the CA / NDES server belongs to another team.

## No signature matched

**Status INCONCLUSIVE.** The bundle has no IME logs, ESP registry or event exports.
1. Re-run the collector from an elevated prompt (Shift+F10 at OOBE is already elevated).
2. Check `collector-run.log` and the "Collection notes" section for sources marked not found or error.
3. If IME logs are missing, the device failed before the IME was installed. Look at the MDM event log export and `mdmdiag/MDMDiag.cab` for enrollment or policy errors.

**Status HEALTHY but the ESP still failed.**
1. Compare the ESP timeout with the real install time in `AppWorkload.log`.
2. Check the blocking app list for apps not assigned to the device (ESP waits forever on them in some cases).
3. Check `events/AAD-Operational.txt` for sign-in or token errors (user ESP).
4. Collect a second bundle after the next failure and compare. Escalate with both bundles.

## Error code quick reference

| Code | Meaning | Section |
| --- | --- | --- |
| `0x87D1041C` / `-2016345060` | App not detected after a successful install | ESP-003 |
| `1618` | Another MSI install already in progress | ESP-002 |
| `0x80244007` | Store / Windows Update SOAP fault | ESP-002 |
| `0x8024401C` | Store / Windows Update HTTP timeout | ESP-002 |
| `0x81036502` | ESP app install failure (check which app) | ESP-004 if Office, else see app logs |
| `0x80072EE2` | Network timeout | ESP-006 when on a certificate profile |
| `0x80072EFD` | Cannot connect to server | ESP-006 when on a certificate profile |
| `0x8018002B` | Enrollment / certificate request rejected | ESP-006 when on a certificate profile |
| EDAM `Status 50`, `55`, `60` | LOB MSI enforcement in progress, retrying or failed | ESP-001 |
| Office CSP `Status 997`, `1460` | Office still installing, or out of time | ESP-004 |
