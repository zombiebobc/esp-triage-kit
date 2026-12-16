# ESP Design Checklist

Preventive checks for an Enrollment Status Page (ESP) and Autopilot design. Each item maps to a failure the triage kit detects. Review this before a new deployment wave and after any change to the blocking app list.

## 1. Blocking app list

- [ ] The ESP blocks on **selected** apps, not "All". Target 3 to 6 apps that must exist before the user signs in (security agent, VPN, core productivity).
- [ ] Every blocking app is assigned as **Required** to the device (or user, for user ESP) group used by this ESP profile.
- [ ] No blocking app depends on user sign-in to install (per-user installers).
- [ ] Everything else installs after the desktop loads.

## 2. App types (ESP-001, ESP-002)

- [ ] **Win32 only** in Device ESP. No *Windows MSI line-of-business* apps mixed with Win32 apps.
- [ ] Every MSI that must install during ESP is wrapped as Win32 with an MSI product-code detection rule.
- [ ] Return codes on every Win32 app still include `1618 = Retry` and `3010 = Soft reboot`.
- [ ] Hybrid-joined devices: no GPO software installation applies to the Autopilot OU.
- [ ] Win32 apps do not chain-install other MSIs in the background after exiting.

## 3. Detection rules (ESP-003)

- [ ] Every detection rule was tested on a clean VM after a silent install as SYSTEM.
- [ ] 32-bit apps on 64-bit Windows: the **Associated with a 32-bit app** toggle matches the real install path or registry view.
- [ ] MSI product codes updated whenever the vendor version changes.
- [ ] Custom detection scripts write to STDOUT and exit `0` only when the app is present.
- [ ] Version-based rules use the exact version format the app writes.

## 4. Microsoft 365 Apps (ESP-004)

- [ ] Only one Microsoft 365 Apps assignment per device (one channel, one architecture).
- [ ] Prefer a Win32 package (setup.exe + configuration XML) when Office must install in ESP, or keep Office off the blocking list.
- [ ] The build network reaches the Office CDN without SSL inspection.
- [ ] ESP timeout allows for the slowest site's Office download.

## 5. Company Portal and Store apps (ESP-002)

- [ ] Company Portal is **not** on the blocking list.
- [ ] Store apps are deployed as *Microsoft Store app (new)* and are not ESP blockers.
- [ ] Proxy / firewall allows Store, Delivery Optimization and Windows Update endpoints from the build network.

## 6. Timeouts and retries (ESP-004, ESP-005)

- [ ] ESP timeout is at least 60 minutes (longer for slow sites or large blocking apps).
- [ ] **Allow users to reset device if installation error occurs** is on for pilot groups.
- [ ] **Turn on log collection and diagnostics page for end users** is on, so L1 can collect without Shift+F10.
- [ ] No managed installer (App Control for Business) policy change during an active deployment wave.

## 7. Certificates (ESP-006)

- [ ] Intune Certificate Connector shows *Active* with recent sync, and its own certificate is not near expiry.
- [ ] At least two connector servers for SCEP/PKCS used in ESP.
- [ ] Trusted root profile and SCEP/PKCS profile assigned to the same object type (device vs user).
- [ ] Wi-Fi / VPN profiles that need a certificate are not required for the device to finish ESP, unless the build network needs them.
- [ ] NDES URL reachable from the build network.

## 8. Scripts and policies

- [ ] Platform scripts run in under 5 minutes and do not reboot the device.
- [ ] No policy in Device ESP forces a reboot (for example certain BitLocker or Windows Update settings) without testing.
- [ ] Security baselines tested with the exact blocking app list before rollout.

## 9. Test before rollout

- [ ] One clean Hyper-V or physical device provisioned end to end with the final ESP profile.
- [ ] Triage kit run on that device after success: status should be `HEALTHY / NO KNOWN SIGNATURES MATCHED`.
- [ ] Deliberate failure test: assign one broken detection rule to a test group and confirm the kit flags ESP-003.
- [ ] Results and ESP profile version recorded in the change ticket.
