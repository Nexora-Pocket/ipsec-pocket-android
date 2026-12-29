# IPsec Pocket for Android

An IPsec VPN client for Android with IKEv1 and IKEv2, published by Nexora Pocket. It is built on
strongSwan 6.0.6 and OpenSSL 3.5.10 and is not affiliated with either project, Fortinet or Google.

This is the complete source code of the app as distributed. Help and bug reports: open an issue
or write to support@nexorapocket.com.
Never post passwords, pre-shared keys or full logs in an issue. [Privacy policy](PRIVACY.md).

## Changes to strongSwan

strongSwan was modified by Nexora Pocket in December 2026:

- `src/frontends/android`: new user interface, profile editor with automatic detection, encrypted
  profile storage, import and export, IKEv1 and further authentication methods, traffic counters,
  packet header capture, ping test, heartbeat and automatic reconnection.
- `src/libcharon`: single dead peer detection request (`ike_sa_t.probe`) and IKEv1 changes for Android.

strongSwan's integration test suite (`testing/`) is not included. It is not part of the app.

The full file list is in [MODIFICATIONS.md](MODIFICATIONS.md).

## Build

Needs JDK 21, Gradle 8.14, Android SDK 36, build-tools 36.0.0 and NDK 27.3.13750724.

1. Unpack OpenSSL 3.5.10 from openssl.org. The archive used here has SHA-256
   `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
2. In `baseline-v0.1/src/frontends/android`, build the crypto library once:
   `ABIS="arm64-v8a armeabi-v7a" NO_DOCKER=1 ANDROID_NDK_ROOT=<ndk> OPENSSL_SRC=<openssl-3.5.10> bash openssl/build.sh`
3. Put `sdk.dir=<android sdk>` in `local.properties`.
4. Run `gradle :app:assembleRelease`. The APK is in `app/build/outputs/apk/release/`, unsigned.
   Sign it with a key of your own to install it.

## License

The source is under the GNU General Public License, version 2 or later. See `COPYING` and
`baseline-v0.1/LICENSE`. The built app is distributed under version 3 or later, because it also contains
Apache 2.0 code. [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) explains this. The app comes with no
warranty.

The license gives no rights to the "IPsec Pocket" and "Nexora" names and logos. See
[TRADEMARKS.md](TRADEMARKS.md).
