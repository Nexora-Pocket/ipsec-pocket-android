# Changes to strongSwan

IPsec Pocket is a modified version of strongSwan 6.0.6. Nexora Pocket made all of the changes below in
December 2026. The list comes from comparing `baseline-v0.1/src` with the upstream `6.0.6` tag.

Paths starting with `android/` are in `baseline-v0.1/src/frontends/android/app/src/main/`.

## Changed files

| File | Change |
|---|---|
| `src/libcharon/sa/ike_sa.c`, `ike_sa.h` | New `probe` method that sends one dead peer detection request |
| `src/libcharon/Android.mk` | Builds the `xauth-generic` and `unity` plugins, which IKEv1 needs |
| `android/jni/Android.mk`, `android/jni/libandroidbridge/Android.mk` | IKEv1 and the two plugins turned on, BYOD plugins turned off, new source files added |
| `android/jni/libandroidbridge/charonservice.c`, `.h` | Traffic counters, packet capture calls and gateway alive or silent states |
| `android/jni/libandroidbridge/backend/android_service.c` | IKEv1 and more sign-in methods, heartbeat, reconnection, packet counters |
| `android/jni/libandroidbridge/backend/android_creds.c`, `.h` | Pre-shared keys |
| `android/java/.../logic/CharonVpnService.java`, `NetworkManager.java` | Starts from the new screens; reacts to network changes and heartbeat |
| `android/java/.../data/LogContentProvider.java` | Own content provider name |
| `android/java/.../ui/MainActivity.java` | BYOD features turned off |
| `android/AndroidManifest.xml`, `android/res/values/strings.xml` | App name, screens and permissions |
| `build.gradle`, `app/build.gradle`, Gradle wrapper, `.gitignore` | Application ID, version, tool versions and signing from a private folder |

## New files

| File | Purpose |
|---|---|
| `android/java/.../logic/PocketSession.java` | Hands a profile to the VPN service |
| `android/java/.../ui/PocketVpnActivity.java` | The app's screens and encrypted profile storage |
| `android/java/.../ui/AutoSetup.java`, `ProposalFix.java` | Automatic detection of gateway settings |
| `android/java/.../ui/ProfileImport.java`, `ProfileExport.java` | Profile import and export |
| `android/java/.../ui/CaptureSession.java`, `CaptureExport.java`, `Diagnostics.java` | Packet capture and counters |
| `android/jni/libandroidbridge/backend/heartbeat.h`, `packet_capture.c`, `packet_capture.h` | Native heartbeat and capture |
| `android/assets/`, `android/res/drawable/pocket_icon.xml`, `tab_*.xml` | License texts, privacy text and icons |

## Left out

`testing/` (strongSwan's integration tests), Nexora Pocket's own tests, `src/frontends/gnome` and `src/frontends/osx`. None of them
is part of the app.

The `Makefile.in`, lexer, parser and similar generated files come from strongSwan's release archive,
not from Nexora Pocket.
