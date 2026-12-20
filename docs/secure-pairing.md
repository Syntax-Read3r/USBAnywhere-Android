# Secure Pairing v1

Use a USB device plugged into an Android phone from a Windows 11 x64 PC on the same Wi-Fi. Both apps need builds that implement v1. The 3.6.0 Android release does not provide this listener. Android 10 (API 29) or later, a working [TLS 1.3 provider](https://developer.android.com/reference/javax/net/ssl/SSLSocket), [Android Keystore](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec), USB host support and an OTG cable or adapter are required. Windows uses the existing signed USB/IP driver. Android 8 and 9 retain legacy functionality.

```text
Windows app + signed driver  ── mutual TLS 1.3 / TCP 3243 ──▶ Android phone ── USB OTG ──▶ key
                                                                                         ↑
                                                                                   physical touch
```

**Trust both endpoints.** The PC gets USB access to the entire selected device, including its other interfaces. The phone mediates the USB traffic. A compromised endpoint can observe or alter it. Pair only a PC you would plug that device into. The tunnel preserves a physical touch when requested. No hotspot, Internet service, subscription, SSH change, driver replacement or key configuration is required.

## Pair and share

1. On Android open **Settings → Secure only**. This stops existing shares, legacy discovery, controls, Android client sessions and Sunshine handoff. The server stays stopped until started. On Windows close other USB/IP sessions, remove any kernel boot attachments and open **Pair → Secure pairing · Android**. Each app displays its own public certificate fingerprint.
2. Copy the PC fingerprint **from Windows to Android** or type it manually. Check all 64 digits against the Windows screen. Tick the verification box and choose **Approve PC**. Never accept a fingerprint supplied by a network probe. Copying through an untrusted channel still requires comparing the complete values on the trusted screens.
3. Transfer the **phone fingerprint to Windows**. Enter the phone’s Wi-Fi IPv4 address manually. Use Android Wi-Fi details if several network interfaces are present. Check both full values on both screens, confirm and choose **Approve phone**. A network address is only a route. Never use a six-digit code or a `UA2:` token in either fingerprint field.
4. Plug in the intended USB device. On **Server**, grant Android USB permission and turn on sharing for that device. Only one PC and one selected USB device are supported at a time. Selecting another replaces the previous selection. Confirm that the correct device is selected before pressing **Start**.
5. On Windows use the secure profile to list and attach the device. Choose **Add to Favorites** with **Attach mode → Always** and enable **Match by VID:PID** to allow a changed bus ID. Windows also checks the revision. Android gets the listed revision from the [USB device version](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/services/usb/java/com/android/server/usb/descriptors/UsbDeviceDescriptor.java) before opening the device. Leave both apps running. Windows owns the reconnect attempts and backs off on temporary failures. Android accepts new authenticated connections and rechecks the grant and OS permission. Touch the key only when the application requests it.

**Paired** means approval is stored. **Connecting** means a TLS handshake is underway. **Verified** indicates a live authenticated connection. Listing is brief and may return to Paired immediately. **Attached** means the device was opened for the verified connection. An open port, a saved favorite or a notification alone proves neither authentication nor attachment.

**Automatic connection requires both approvals and a local USB grant.** Keep the Android server running and leave Windows automatic favorites enabled (`AutoConnectFavorites`, on by default). Choose **Always** for the intended favorite. Starting the Android service on insertion is a separate opt-in. If the server was stopped, open Server and grant permission if needed.

**No unique readable serial** means selection lasts for the current attachment only. Select the device again after unplugging or Android process restart. Duplicate serials can clear a saved selection. Windows cannot use a reused bus number or VID/PID to restore Android authorization.

Windows compares the listed VID/PID and revision with the IMPORT response before passing it to the driver. A mismatch stops attachment. Refresh and check the device on the phone. If a saved favorite lacks the revision or the device firmware changed, remove that favorite and add it again from the verified list. A persistent difference between Android's reported version and USB descriptor requires investigation.

On suspend Windows closes secure tunnels even when the ordinary auto-detach setting is off. On wake only eligible favorites reconnect. If a connection closes before the first authenticated reply, Windows may stop retries. Check both approvals and re-pair if needed. Use test data for diagnostics. Secure-only clipboard summaries and ZIP exports omit the model, bind address, USB inventory and raw logs.

## Sharing with the screen off

Update the existing **USBAnywhere Pairing Preview** APK in place. Keep your paired phone and Windows profile. In **Server**, enable **Extended background sharing** before connecting, allow notifications and press **Start**. This is separate from the **Keep screen on** display setting, which you can turn off. Enabling the option alone does not start sharing or grant access to USB.

Open **Battery optimization** or **App info** and allow background battery use for the preview if Android restricts it. On vivo, check **Settings → Battery → Background power consumption management** (后台耗电管理). Look for **Allow high background power consumption** (允许后台高耗电). Menu names vary. This can increase battery drain. Do not disable power management for the whole phone.

The ongoing service notification shows the connection state and includes **Stop sharing**. For testing, attach from Windows, press Home, then lock the phone and check again after several minutes. Check the notification when you wake the phone. Record whether sharing stopped, Wi-Fi dropped, or the USB device disappeared. Test a short Wi-Fi interruption separately. Keep the Windows favorite on **Always** for reconnection.

The service renews a timed CPU wake lock while extended sharing runs. New authorized attachments request TCP keepalive probes to release stale claims after a lost connection. Idle keys can wait for touch. These measures cannot override Android Doze, vendor restrictions, USB power loss, force-stop or a revoked permission. Stop the server when finished. No screen-off guarantee has been verified on physical hardware.

## Stop, recover or roll back

- **Stop** on Server closes sockets, releases USB claims and stops the foreground service. To prevent future automatic starts, disable the boot and USB startup options. Turn off the device switch or choose **Forget USB selection** in Settings to clear device authorization, including when the device is absent. Disable Windows auto-connect if retiring a favorite.
- **Revoke PC** stops the session and clears the approval and USB selection. Also use **Forget phone** on Windows when retiring the pairing. Replacing either key requires a new full comparison. Use **Replace phone key and revoke PC** on Android or **Replace PC key** on Windows. Never bypass an unexpected change. Investigate it on the trusted devices first.
- **Failed** or an unavailable listener means to check both clocks, TLS 1.3 availability, the two pins, the selected bind address and TCP 3243. Check Wi-Fi client isolation and firewall rules. A busy or unavailable bind address is retried with bounded backoff. A failed secure start leaves the server closed. If the IP changes, enter the new address on Windows and verify the pins. A lost Keystore key, expired certificate or restored stale approval requires fresh approval. Check storage and replace the key if needed.
- **No device listed** means to check the local switch and Android permission. After unplugging, approve any OS prompt again. The phone remembers a digest of a unique nonblank USB serial together with the model. Bus numbers can change. A missing or ambiguous serial requires manual selection for the current plug. USB descriptors can be imitated. They do not authenticate a PC. Android may reserve some composite HID interfaces. A refused interface claim prevents secure import.
- **Legacy compatibility** is separate. Stop sharing, forget the profile on Windows and explicitly turn off Secure only, confirming the warning. Review historical shares, startup settings and the optional HTTP webhook before starting legacy use on a trusted network. Windows can keep former secure addresses reserved. Use a separate legacy endpoint. Switching off removes the secure approval. An older APK has no secure listener. Never roll back by silently pointing a protected profile at a legacy port.

## Wire and storage contract

| Layer | Required behavior |
| --- | --- |
| Identity | Independent, finite, self-signed X.509 ECDSA P-256 leaves signed with SHA-256. Android uses a non-exportable Keystore signing key and a three-year serverAuth leaf. Windows provides a clientAuth leaf. Exactly one role per certificate. The Android certificate builder supplies the EKU while the platform signs. No global provider or trust-store changes. |
| Pin | SHA-256 of the complete DER leaf, encoded as 64 lowercase hexadecimal characters. Input permits ASCII hex in either case, spaces and colons. Decode exactly 32 bytes. Empty, malformed and self pins fail. Trust is scoped to the app. Android keeps the selection and both public pins in an atomic private no-backup file, with a separate secure-mode preference. |
| Connection | Windows initiates TCP 3243. Require TLS 1.3, proof of key possession, certificate validity, correct role and exact pre-approved pin at each end. Android requests a client certificate with an empty CA hint for the pinned self-signed PC. Each connection gets a fresh TLS context. No early data, system CA fallback or weaker retry. |
| Management | USB/IP 1.1.1 (`0x0111`) starts directly inside TLS. Send `01 11 80 05 00 00 00 00` for DEVLIST. Reconnect and authenticate for IMPORT (`01 11 80 03 00 00 00 00` followed by the zero-padded 32-byte bus ID). A denied IMPORT gets a nonzero status. USB transfers continue on the successful IMPORT stream. |
| Authorization | Check selection, current attachment and permission at list and import, before opening or claiming USB. A duplicate cannot take a live claim. Unplug, permission loss, network loss, stopping or revoking closes affected sockets. A failed handshake reaches no USB backend. |
| Separation | No mDNS, UDP discovery, inventory, BIND, UNBIND, PAIR or HTTP handoff in Secure only. Protected operations never contact TCP 3240 or 3241. Legacy Android USB/IP (default TCP 3240), discovery/control (TCP/UDP 3241) and HTTP handoff (default TCP 3242) are plaintext. A separate VPN can protect the network path. A legacy code, token or webhook password does not encrypt it. |

Report security issues privately under [the security policy](../SECURITY.md). Use synthetic traffic for diagnostics. Never attach raw captures, USB payloads, pairing records, fingerprints, serials, private addresses, usernames, local paths or keys to public reports.

## Reproduce the checks

Record each result as pass, fail or pending. Keep the two tested commit IDs with the run. A passing loopback run exercises transport and policy, without validating a real USB device or driver.

| Evidence | Record for this run |
| --- | --- |
| Android commit / Windows commit | pending / pending |
| Android API, model, USB hardware / Windows OS and driver | pending / pending |
| Java, Android tools, PowerShell and .NET versions | pending |
| Android CI link / Windows CI link | pending / pending |
| JVM tests and debug APK / release APK / lint / diff | pending / pending / pending / pending |
| Paired loopback / disposable emulator / physical hardware | pending / pending / pending |

Use Temurin 21 for Gradle, the JDK 17 toolchain requested by the project, wrapper 9.9.4, AGP 9.5.3, Kotlin 2.4.21, Android SDK 37, NDK 28.2.13676358 and CMake 3.22.1. Set `JAVA_HOME` and `ANDROID_HOME` and accept the SDK licenses. No production signing material is needed. Run from the Android root in PowerShell.

```powershell
git rev-parse HEAD
java -version
.\gradlew.bat testDebugUnitTest assembleDebug --no-daemon
.\gradlew.bat test assembleRelease --no-daemon
.\gradlew.bat lintDebug --no-daemon
git diff --check
```

Expect zero failed tests, both APK builds, zero lint errors and no whitespace errors. With no release credentials the release APK is unsigned. The Android PR workflow already runs the debug test and build command independently. Test identities are generated at runtime. The tests cover successful TLS and USB/IP, rejected certificates and plaintext, direct IMPORT, permission loss, reconnect, duplicate imports and revocation.

### Paired test without hardware

Use Windows 11 x64, PowerShell 7.4+, .NET SDK 9 and reviewed sibling checkouts. Run from the **Windows** root.

```powershell
git rev-parse HEAD
git -C ..\USBAnywhere-Android rev-parse HEAD
.\tools\Test-SecurePairing.ps1 -AndroidRepo ..\USBAnywhere-Android
```

The Windows test supplies a disposable public pin in `client.sha256`. Its private temporary directory is passed to `tools/Start-SecurePairingPeer.ps1 -WorkDir <path>`. This runs the production Kotlin TLS and USB/IP management code with fake USB and a temporary server identity. The peer listens on loopback only and atomically writes UTF-8 without BOM `ready.json` containing `port` and `serverSha256`. A `stop` file or the two-minute peer timeout ends the run. The test port is absent from production settings.

Expect mutual TLS 1.3, exactly one synthetic device at `1-2`, a fresh successful IMPORT through the Windows loopback bridge, a verified GET_CONFIGURATION transfer, rejection of an unapproved PC and an incorrect server pin, then a successful final list. A missing companion is pending. Changed helper checksums require review in the Windows checkout. Neither repository needs its companion for ordinary PR CI.

The simulated driver sends USB/IP CMD_SUBMIT. Android parses the request with its production command reader and a synthetic device returns configuration 1 through the production RET_SUBMIT writer. Windows verifies the command, sequence, status, length, error count and payload. The peer checks that the USB lease was released before server shutdown. Real driver attachment, Android Keystore, hardware USB transfers and physical touch remain separate device checks.

### Disposable emulator checklist

Use a new isolated AVD. Check `adb devices` and set `ANDROID_SERIAL` explicitly. Only install on an empty test target. Never replace an installed app or clear its data.

```powershell
adb shell pm list packages com.usbanywhere
adb install app\build\outputs\apk\debug\app-debug.apk
adb shell am start -n com.usbanywhere/.MainActivity
adb shell input keyevent KEYCODE_DPAD_DOWN
adb shell input keyevent KEYCODE_DPAD_CENTER
adb shell ss -ltnu
adb shell dumpsys activity services com.usbanywhere
```

| Action and expected result | Outcome |
| --- | --- |
| Navigate with D-pad and activate controls. Check visible focus, full fingerprint, manual input, copy and explicit approval. Invalid input cannot be approved. | pending |
| Start legacy, then enable Secure only. Confirm 3240, TCP/UDP 3241 and 3242 close. Starting without approval or with 3243 occupied fails closed. | pending |
| Pair a disposable PC. Check TLS 1.3 and an empty DEVLIST without USB. Confirm a cold restart retains the Keystore identity. Only 3243 listens. | pending |
| Background the app. Check the foreground notification and locks. Stop, revoke and replace the key. Expect disconnection, released locks, a changed pin after replacement and no legacy restart. | pending |
| Test API 26–28 gating, boot opt-in, Wi-Fi loss and a denied USB grant. No unauthorized attachment or plaintext fallback. | pending |

### Physical device checklist

Use a test phone and PC. Record each row separately. Never change the key PIN, reset the key, enroll a credential or alter SSH access.

| Step | Expected result | Outcome |
| --- | --- | --- |
| Approve both full fingerprints and select just the intended key. Enable auto-connect. | One verified attachment. No other device listed. | pending |
| Open Windows Settings → Accounts → Sign-in options → Security key → Manage. Touch the key when prompted and close without changes. | Physical touch is requested and recognized. | pending |
| Unplug and replug. Grant permission if prompted. | Claims release, then one verified attachment for a unique approved device. | pending |
| Interrupt and restore Wi-Fi. | One verified reattachment after recovery. | pending |
| Sleep and wake the PC. | One verified reattachment. | pending |
| Revoke during use. | Immediate disconnect. No reconnect until valid approval and local USB selection are restored. | pending |
| Stop sharing and disable optional startup. | No listener or active claim remains. | pending |

Before any merge, recheck both fork and upstream main branches, repeat the paired check on the proposed revisions and obtain human review and explicit maintainer approval.
