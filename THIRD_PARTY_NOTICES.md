# Third-party software in IPsec Pocket

| Component | Version | License | Source |
|---|---|---|---|
| strongSwan | 6.0.6, modified | GPL 2.0 or later | This repository; https://www.strongswan.org |
| OpenSSL (libcrypto) | 3.5.10, unmodified | Apache 2.0 | https://github.com/openssl/openssl/releases/tag/openssl-3.5.10 |
| AndroidX appcompat, core, lifecycle-process, preference, localbroadcastmanager and what they pull in | 1.7.1, 1.17.0, 2.9.4, 1.2.1, 1.1.0 | Apache 2.0 | https://android.googlesource.com/platform/frameworks/support |
| Material Components for Android | 1.13.0 | Apache 2.0 | https://github.com/material-components/material-components-android |

Used only to build or test, and not in the app: Gradle, the Android Gradle plugin, the Android SDK and
NDK, JUnit, AssertJ and Mockito.

## The license of the installable app

The source files stay under GPL version 2 or later. The built app also contains Apache 2.0 code, and the
Free Software Foundation considers Apache 2.0 compatible with GPL version 3 but not with version 2.
Nexora Pocket therefore distributes the built app under **GPL version 3 or later**, using the "or any
later version" choice that strongSwan gives. See [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt).

License texts: [COPYING](COPYING) (GPL 2.0), [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt),
[LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt) and `baseline-v0.1/LICENSE` (strongSwan's own terms).
