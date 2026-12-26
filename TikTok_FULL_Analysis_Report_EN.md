# CONFIDENTIAL — TikTok (`com.zhiliaoapp.musically`) v48.4.2 — Full Security Analysis Report

> **CONFIDENTIAL — DO NOT DISTRIBUTE OUTSIDE AUTHORIZED RECIPIENTS**
>
> This document consolidates the first-pass report (`TikTok_Guvenlik_Analiz_RAPORU.md`, 11 findings), the
> fragmented working parts (`extracted/p0.txt` … `p12.txt`) and the **second-pass deep analysis**
> (`TikTok_Derin_Analiz_RAPORU.md`) into a single report. It is prepared for **responsible disclosure** to the
> ByteDance / TikTok security team. The analysis is **static only**; no attack or exploitation attempt was made
> against any live system or account.
>
> **Redaction notice:** values listed in §0.1 are replaced with `REDACTED` in this distribution copy.
> Working evidence and the unredacted original remain offline.

---

## 0. Document Guide

This is the **single-file final report**. Contents:

| Section | Content |
|---|---|
| 1 | Executive summary + fact sheet |
| 2 | Reading key (finding status, confidence, source grading) |
| 3 | Threat model and attack-surface inventory |
| 4 | **FINDING-01 … FINDING-13** — 13 findings with code evidence |
| 5 | First-pass claims that were closed or corrected |
| 6 | Negative results (checked, correctly implemented) |
| 7 | Positive security controls |
| 8 | Consolidated remediation plan |
| 9 | Methodology, tooling, evidence files |
| 10 | Limitations and intelligence gaps (EEI) |
| 11 | Reproducibility protocol and verification steps |
| 12 | Legal notice and responsible disclosure |

**Fast lookup for a single finding:** pick the row in the §8 table, then search the same number in §4.
Second-pass findings are tagged `[NEW]`, items escalated from pass 1 `[ESCALATED]`, rewritten items `[REVISED]`.

### 0.1 Redaction index

| Item | Where it appeared in the original | Redaction |
|---|---|---|
| Google Maps API key (`AIza…`) | §4 FINDING-10 manifest table | `REDACTED` |
| Google OAuth client IDs (4) | §4 FINDING-06 / FINDING-10 | `REDACTED` |
| Kakao OAuth client key | §4 FINDING-06 / FINDING-10 | `REDACTED` |
| Facebook app client token / app ID | §4 FINDING-10 | `REDACTED` |
| AdMob application ID | §4 FINDING-10 | `REDACTED` |
| `TTOPEN_SDK_NEWSARTICLE_CLIENT_KEY`, `APPKEY` | §4 FINDING-10 | `REDACTED` |
| OEM (`oplus`/`coloros`) AUTH_CODE blobs | §4 FINDING-10 | `REDACTED` |
| Amazon Appstore API-key JWT (clientId, appFamilyId, appVariantId, `appSig`, `appSigSha256`, `id`, `iat`) | §4 FINDING-13 | `REDACTED` |

---

## 1. Executive Summary

> **CONFIDENTIAL — DO NOT DISTRIBUTE OUTSIDE AUTHORIZED RECIPIENTS**
>
> This report was prepared for responsible disclosure to the developer (ByteDance / TikTok) security team.
> The analysis was performed by static code review only. No attack attempt was made against live systems.

| Field | Value |
|---|---|
| **Application** | TikTok |
| **Package** | `com.zhiliaoapp.musically` |
| **Version** | 48.4.2 (versionCode: 2024804020) |
| **Min SDK / Target SDK** | 23 / 36 |
| **APK size** | 498,703,134 bytes (~475 MB) |
| **DEX files** | 58 multidex (classes.dex … classes57.dex) |
| **Native code** | 594 shared objects (arm64-v8a + armeabi-v7a) inside 26,624 zip entries |
| **Signing** | v1 + v2 + v3 |
| **Certificate** | `CN=musical.ly, OU=android, O=musical.ly Inc., L=Shanghai, C=86`<br>SHA-256: `9041803e91bcb814b4b4399fb5c85a91640b755e5e8ba76813814bf4cf2ab5ba`<br>Validity: 2015-04-28 → 2040-04-21 |
| **Analysis date** | 2026-12-26 |
| **Method** | Static analysis (androguard, jadx, APKiD, DEX string / class-def sweep) |

> **Note:** the original fact sheet said *"11 findings"* — that is the pass-1 count. This **consolidated** report
> contains **13 findings** (§1.1). The *"26,624 native libraries"* figure was the zip entry count; the real `.so`
> count is **594** (arm64 **300** + armeabi-v7a **294**). Corrected values are in §1.2.

The app follows a server-client architecture, so authentication tokens, session keys and device identifiers are
**the most critical attack surface**. Several findings here could allow these secrets to be **captured by
third-party applications or by an attacker on the network**.

### 1.1 Finding count (consolidated)

| Category | Count | Findings |
|---|---|---|
| 🔴 Critical | 1 | FINDING-02 |
| 🟠 High | 7 | FINDING-03, 04, 05, 06, 07, 08, 09 |
| 🟡 Medium | 4 | FINDING-01 (revised), FINDING-10, FINDING-11, **FINDING-12 [NEW]** |
| 🔵 Low | 1 | **FINDING-13 [NEW]** |
| **TOTAL** | **13** | Second pass revised FINDING-01, closed 2 claims, added 2 new findings |

### 1.2 Verified fact sheet (re-measured while producing this document)

| Field | Value |
|---|---|
| APK zip entries | **26,624** |
| Total uncompressed size | **1,253,765,442 bytes** |
| DEX files | **58** (classes.dex … classes57.dex) |
| arm64-v8a `.so` | **300** |
| armeabi-v7a `.so` | **294** |
| `assets/` entries | **817** |
| `res/` entries | **24,933** |
| Total DEX `class_def` entries | **499,904** classes |

---

## 2. Reading Key

### 2.1 Finding status

| Status | Meaning |
|---|---|
| **CONFIRMED** | Proven by manifest / decompiled source / binary strings |
| **HIGH** | Code path proven; runtime reachability inferred from manifest attributes only |
| **CONDITIONAL** | Depends on an unobserved runtime state (device, server configuration) |
| **CLOSED** | A previous-pass hypothesis was disproved |
| **NEGATIVE** | Checked and correctly implemented — no finding |

### 2.2 Source reliability (Admiralty-derived)

| Code | Source |
|---|---|
| **A1** | Manifest/AXML + decompiled Java (direct evidence) |
| **B2** | Native library string table / exported symbols |
| **C3** | Regex or bulk-scan result (context verified) |
| **D4** | Inference / analyst judgement — additionally flagged |

### 2.3 CVSS

All CVSS v3.1 scores are **estimates based on static analysis**; they were not validated against a running target.

---

## 3. Threat Model and Attack-Surface Inventory

The application runs on a server-client architecture; the secrets below are stored and managed on the device.

### 3.1 Supply chain / anti-analysis layer (second pass)

| Layer | Component |
|---|---|
| Packer | DexGuard (`mt.protector`); mixed dexlib/unknown compilers across 58 dex files |
| Native dex encryption | `libEncryptor.so` + dex embedded inside `.so` (`libdex_df_*.so`, 24 modules) |
| Anti-hook | `libartshadowhook.so`, `libbytehook.so`, `libshadowhook.so`, `libmetasec_ov.so`, `liboecsec_ov.so`, `libnpth.so`/`_dumper`/`_unwind` (APKiD: syscall-based) |
| Anti-VM | `Build.MODEL/MANUFACTURER/FINGERPRINT/PRODUCT/BOARD/HARDWARE/TAGS`, `ro.kernel.qemu`, emulator file check in 40+ dex files |
| Anti-debug | `classes32.dex`: `Debug.isDebuggerConnected()` |
| Integrity | Play Integrity API (classes14/18/46) + `integrity.properties` |
| Trust enforcement | TikTok TNC / server side; **no static pin set** inside the APK (FINDING-01) |

### 3.2 Sensitive data held on the device

| Data | Location / mechanism |
|---|---|
| OIDC `id_token` + DPoP private key (`BLOB`) | Keva, AES-256-GCM (key in `AndroidKeyStore`) |
| `device_secret`, `device_migrate_ticket` | Keva |
| `key_account_info` | SharedPreferences `account_sec_share_data` (**cleartext**) + `AccountManager.setUserData` |
| Session cookies (`sessionid`, `sid_tt`, `sid_guard`, `uid_tt`, `tt_csrf_token`, `ttwid`, `odin_tt`) | WebView / CookieManager |
| Device ID (DID), `m_device_id`, mapping tokens | AppLog / Keva / provider extras |
| Pre-install attribution data (`install_referrer`, channel/campaign) | SQLite `preinstall_attribution.db` |
| OAuth client identities / Amazon API-key JWT | Manifest meta-data + `assets/api_key.txt` |

### 3.3 Manifest attack surface (re-counted in pass 2)

| Element | Count | Note |
|---|---|---|
| `<activity>` + `<activity-alias>` | 487 | 13 are `exported=true` with custom scheme / BROWSABLE |
| `<provider>` | 12 | 6 are `exported=true`; **5 have no permission / `readPermission`** |
| `<service>` | 90 | 16 are `exported=true` |
| `<receiver>` | 61 | 12 are `exported=true` |
| Custom permissions declared | 6 | all `protectionLevel=signature` (0x2) ✓ |
| `uses-permission` | 69 | 18 of the runtime/dangerous class |

**The most critical dimension:** the `ContentProvider` surface. 4 providers are `exported=true` with **no read
permission defined**: `OneTapLoginTokenProvider` (write-only permission), `AccountInfoProvider` (write-only
permission), `ExportedShellProvider`, `SecShareDataProvider` (no permission at all).

---

## 4. Findings

> Each finding follows: severity + CVSS + CWE → evidence (code) → issue → attack scenario → impact → recommendation.
> `[NEW]` = first time in this document, `[ESCALATED]` = a pass-1 note turned into a proven finding,
> `[REVISED]` = rewritten with evidence.

### 🟡 FINDING-01 — Network Security Config: SSL pinning override, cleartext traffic and disabled Certificate Transparency `[REVISED]`

> **Second-pass revision (evidence-based):** this finding's assumption that *"the app may enforce pinning in code
> or natively"* **could not be verified — the opposite was proven**. `libsscronet.so` *exports* the pinning API and
> failure path (`Cronet_EngineParams_public_key_pins_add`, `StaticKeyPinningEnforcement`,
> `SSL_PINNED_KEY_NOT_IN_CERT_CHAIN`, `pin-sha256=`), but **none of the 58 dex files contains a single base64 pin
> value** (`pin-sha256`, `PublicKeyPins`, `certificatePinner`, `sha256/<base64>` sweep: 0 real pins). It also exports
> `Cronet_EngineParams_enable_public_key_pinning_bypass_for_local_trust_anchors_set/get`.
> **Conclusion:** the trust chain for pinned hosts is **the system CA store only**, with CT disabled.
> `overridePins="true"` therefore does not merely "make pinning overridable" — with **no effective pin set** it
> effectively means **"no pinning + no CT"**. The original pass-1 body is kept below for transparency.

**Severity: CRITICAL (pass 1) → MEDIUM (revised) | CVSS v3.1: 8.7 → 5.3 estimate — AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N**
**CWE-295 (Improper Certificate Validation), CWE-319 (Cleartext Transmission), CWE-347**

**Evidence — `res/au/s.xml` (networkSecurityConfig `@7F150017`):**

```xml
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates overridePins="true" src="system"/>   <!-- (1) -->
    </trust-anchors>
    <certificateTransparency enabled="false"/>             <!-- (2) -->
  </base-config>
  <debug-overrides>
    <trust-anchors>
      <certificates src="user"/>                           <!-- (3) -->
    </trust-anchors>
  </debug-overrides>
  <domain-config cleartextTrafficPermitted="true">
    <domain includeSubdomains="false">zero-rating.tiktok.com</domain>
  </domain-config>
  <domain-config cleartextTrafficPermitted="false">
    ... (tiktok/bytedance domains only) ...
  </domain-config>
</network-security-config>
```

**Issues:**

1. **`overridePins="true"`** — declared in `base-config`, so it is **always active**. Because the APK ships no pin
   set, the guarantee pinning is supposed to provide does not exist: trust collapses to the device CA store.
2. **`cleartextTrafficPermitted="true"` (base-config)** — only the listed ByteDance domains are `false`.
   **Every unlisted domain (ad SDKs, analytics, third-party services, newly added services) may use plain HTTP.**
   The manifest additionally carries `android:usesCleartextTraffic="true"` and `android:requestLegacyExternalStorage="true"`.
3. **`certificateTransparency enabled="false"`** — CT checking is off; certificates issued by a fake or malicious CA
   cannot be detected by the CT mechanism.
4. **`<certificates src="user"/>` (`debug-overrides`)** — this block only activates when `android:debuggable="true"`.
   The reviewed build does not set `debuggable`, so the block is **inactive in the release build**; however QA/debug
   variants carrying the same config grant full trust to user-installed CAs.

**Attack scenario (network attacker / hostile Wi-Fi):**

1. The attacker takes a MITM position on a shared Wi-Fi network.
2. With CT disabled and no pin set, a certificate issued by a corporate/malicious CA that is present in the device
   store is accepted by the app.
3. Traffic to domains permitted over cleartext HTTP (ads/analytics/third party) can be read and modified directly.
4. Session cookies (`sessionid`, `sid_guard`, `uid_tt`) and request headers can be captured, enabling account takeover.

**Impact:** session theft, account takeover (ATO), user traffic monitoring, request/response manipulation.

**Recommendation:**
- Set `cleartextTrafficPermitted="false"`; exempt only genuinely required domains with `true` (documented).
- **Remove** `overridePins="true"`; if pinning is intended, declare a `pin-set` and use `overridePins="false"`.
- Set `certificateTransparency enabled="true"`.
- Remove the `debug-overrides` block from release sources (split by build variant).
- Ship an actual pin set (or enforce pinning in `libsscronet` configuration) — otherwise the exported pinning
  machinery provides zero protection.

---

### 🔴 FINDING-02 — `OneTapLoginTokenProvider`: DPoP private key and OIDC tokens exposed to unauthorized `query()`

**Severity: CRITICAL | CVSS v3.1: 8.4 (High) — AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N**
**CWE-926 (Improper Export of Android Application Components), CWE-200, CWE-522**

**Evidence — `AndroidManifest.xml`:**

```xml
<provider
    android:name="com.ss.android.ugc.aweme.account.provider.OneTapLoginTokenProvider"
    android:authorities="com.zhiliaoapp.musically.provider.onetaplogintoken"
    android:exported="true"
    android:writePermission="com.zhiliaoapp.musically.permission.WRITE_OTL_TOKEN" />
    <!-- NOTE: android:readPermission is NOT defined -->
```

`WRITE_OTL_TOKEN` is protected with `protectionLevel="signature"` (0x2); however **`readPermission` is not declared
at all.** By contrast, `AccountInfoProvider` and `WallPaperDataProvider` do declare a `readPermission`/`permission` —
so this is a missed configuration.

**Evidence — `OneTapLoginTokenProvider.java` (decompiled):**

```java
public static void LIZ(MatrixCursor matrixCursor, Token token) {
    matrixCursor.newRow()
        .add("user_id", token.userId)
        .add("id_token", token.idToken)
        .add("id_token_id", token.idTokenId)
        .add("device_secret", token.deviceSecret)      // ← sensitive
        .add("username", token.username)
        .add("avatar_url", token.avatarUrl)
        .add("is_selected", ...)
        .add("last_updated", ...)
        .add("dpop_private_key", token.dpopPrivateKey) // ← PRIVATE KEY!
        .add("dpop_public_key", token.dpopPublicKey);
}
```

`query()` → `LIZJ()` flow:

```java
String callingPackage = oneTapLoginTokenProvider.getCallingPackage();
if (!Intrinsics.LJI(callingPackage, packageName)) {        // caller is not our own package
    if (callingPackage == null || callingPackage.length() == 0) { z = true; }
    else { z = false; }
    if (z || !0tAo.LIZ(C0024035x.LIZ(), callingPackage)) {  // signature check
        return null;
    }
}
...
if (uri.getBooleanQueryParameter("request_did_mapping", false)) {
    ...
    00lT.LJJJ("mapping_device_token", r2.LIZ, bundle);
    00lT.LJJJ("mapping_device_token_sign", r2.LIZIZ, bundle);
    00lT.LJJJ("mapping_device_public_key", r2.LIZJ, bundle);
}
matrixCursor.setExtras(bundle);   // ← m_device_id + launch_time_of_tt ALWAYS added
```

**Issues:**

1. **`dpop_private_key` (the DPoP private key) is included in the `query()` output.** DPoP (RFC 9449) is a
   **proof-of-possession** mechanism designed against token theft; leaking the private key **defeats its entire
   purpose**. An attacker holding a stolen `id_token` + `dpop_private_key` can mint valid DPoP proofs and take over
   the account.
2. **Authorization relies entirely on `getCallingPackage()`.** `ContentProvider.getCallingPackage()` can lose
   reliability under some conditions (legacy/multi-process, proxy provider wrapping, hooking on a rooted device).
   The code checks **only package-name equality** in `insert()`/`delete()` and performs **no signature check**:
   ```java
   if (Intrinsics.LJI(callingPackage, packageName) && str != null) { ... }
   ```
   This is inconsistent with `query()` and exposed to package-name spoofing (hooking, custom ROM, SharedUserId).
3. **`request_did_mapping=true`** returns `mapping_device_token`, `mapping_device_token_sign`,
   `mapping_device_public_key` and `m_device_id` — device-identity mapping (cross-app DID mapping) evidence is disclosed.
4. In `LIZIZ(Token)` the DPoP keys are derived via `0Jxm.LJIIIIZZ(token.idToken, token.dpopPrivateKey, token.dpopPublicKey)`
   and **stored inside the token object** — raising the risk that the private key exists in memory and in the JSON
   blob written to disk.

**Attack scenario (malicious app — Frida/root or SharedUserId context):**

```bash
adb shell content query --uri content://com.zhiliaoapp.musically.provider.onetaplogintoken \
  --projection "user_id:id_token:device_secret:dpop_private_key" \
  --where "ALL_KEYS"
```

or from another app:

```java
Cursor c = ctx.getContentResolver().query(
    Uri.parse("content://com.zhiliaoapp.musically.provider.onetaplogintoken"),
    null, "ALL_KEYS", null, null);
// id_token + device_secret + dpop_private_key are returned
```

On a rooted/hooked device, `getCallingPackage()` can be made to return `"com.zhiliaoapp.musically"`, bypassing the
check. The `0tAo.LIZ()` check inside `query()` relies on the **`oidc_android_client_package_sigs` list stored in Keva**.

**Impact:** full account takeover (ATO), authentication-token theft, collapse of the DPoP proof-of-possession
mechanism, persistent account access.

**Recommendation:**
- Declare `android:readPermission` on the provider with **`protectionLevel="signature"`** (symmetric with `WRITE_OTL_TOKEN`).
- Set `exported="false"` (if sharing between same-signature apps is required, the `signature` permission suffices).
- Never expose `dpop_private_key`; keep DPoP keys in hardware-backed Keystore, non-exportable
  (`setIsStrongBoxBacked`, `setUserAuthenticationRequired(true)`).
- Apply the same signature verification (`PackageManager.checkSignatures`) in `insert()`/`delete()`; do not trust
  `getCallingPackage()` alone — use the `Binder.getCallingUid()` + `PackageManager.getPackagesForUid()` chain.
- Provide `m_device_id` and `mapping_device_token*` only to genuinely required, signed and verified clients.

---

### 🔴 FINDING-03 — `AccountInfoProvider`: the same token set leaks through a second exported endpoint + `device_migrate_ticket` disclosure

**Severity: HIGH | CVSS v3.1: 7.7 — AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N**
**CWE-926, CWE-200**

**Evidence — `AccountInfoProvider.java` (decompiled):**

```java
public final boolean LIZJ() {
    String callingPackage = getCallingPackage();
    if (callingPackage == null || callingPackage.length() == 0) return false;
    Context context = getContext();
    if (Intrinsics.LJI(callingPackage, context != null ? context.getPackageName() : null)) return true;
    return 0tAo.LIZ(034J.LIZ(), callingPackage);       // signature check
}

public static Cursor LIZIZ(AccountInfoProvider p, Uri uri, String str) {
    if (!p.LIZJ()) return null;
    if (Intrinsics.LJI(str, "device_ticket")) {
        return new CursorWrapper(new MatrixCursor(new String[0])) {
            @Override public Bundle getExtras() {
                Bundle bundle = new Bundle();
                00lT.LJJJ("device_migrate_ticket", keva.getString("device_migrate_ticket", ""), bundle);
                return bundle;      // ← device migration ticket
            }
        };
    }
    // ... the same BLOB is decrypted and a 10-column MatrixCursor is returned:
    // user_id, id_token, id_token_id, device_secret, username, avatar_url,
    // is_selected, last_updated, dpop_private_key, dpop_public_key
}

public final Bundle call(String str, String str2, Bundle bundle) {
    if (Intrinsics.LJI(str3, "ping")) return Bundle.EMPTY;
    else if (Intrinsics.LJI("device_ticket", str3) && LIZJ()) {
        Bundle bundle3 = new Bundle();
        00lT.LJJJ("device_migrate_ticket", string, bundle3);   // ← leak via Binder.call()
        return bundle3;
    }
}
```

**Issues:**

1. **The same sensitive token blob (`ONE_TAP_LOGIN_TOKEN_PROVIDER` / `BLOB`) is served through a second exported
   provider.** A single vulnerability therefore leaves a backup exploitation path: fixing FINDING-02 alone may
   leave this endpoint open.
2. **`device_migrate_ticket`** — the ticket used for cross-device account migration — is retrievable via
   `query(..., "device_ticket")` and `ContentProvider.call("device_ticket", ...)`. Because the ticket can be used
   **to sign in on a new device**, it is a critical link in the account-takeover chain.
3. **The `"ping"` operation answers without authentication** (`Bundle.EMPTY`) — letting third-party apps discover the
   provider's existence and reachability (fingerprinting).
4. The provider runs **in the `:account` process** (`android:process=":account"`), but this isolation contributes
   nothing to authorization.

**Impact:** disclosure of the OIDC token + `device_secret` + DPoP private key (same assets as FINDING-02); theft of
the device migration ticket enabling account takeover on a new device.

**Recommendation:**
- Set `exported="false"` or declare `readPermission` + `writePermission` at `signature` level.
- Never return `device_migrate_ticket` over a public API; if transfer is required, use an encrypted, one-time,
  short-TTL, device-bound ticket.
- `call("ping")` should not answer without authentication.

---

### 🔴 FINDING-04 — GCM nonce reuse permitted in token encryption and no user-authentication requirement

**Severity: HIGH | CVSS v3.1: 7.4 — AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N**
**CWE-323 (Reusing a Nonce/IV in Encryption), CWE-311, CWE-613**

**Evidence — `X.0DMD` (`StringEncryptionHelper`, decompiled):**

```java
public final void LIZJ() {
    KeyGenerator keyGenerator = KeyGenerator.getInstance("AES", "AndroidKeyStore");
    keyGenerator.init(new KeyGenParameterSpec.Builder(this.LIZ, 3)
            .setEncryptionPaddings("NoPadding")
            .setKeySize(256)
            .setRandomizedEncryptionRequired(false)   // ← CRITICAL WEAKNESS
            .setBlockModes("GCM")
            .build());
    keyGenerator.generateKey();
}
```

**Issues:**

1. **`setRandomizedEncryptionRequired(false)`** — on Android Keystore this flag **permits reuse of the same IV/nonce**.
   In AES-GCM nonce reuse is a **catastrophic** cryptographic error:
   - XOR of two plaintexts encrypted under the same key and nonce **recovers both plaintexts**.
   - The GCM authentication key (**H = GHASH key**) becomes recoverable → the **"forbidden attack"** allows
     **arbitrary ciphertext forgery**.
   - Both confidentiality and integrity guarantees collapse.
   - Although the code generates the IV with `new SecureRandom().nextBytes(bArr)`, the flag being `false` means
     **the attacker (or another code path using the same key) can control the IV.**
2. **`setUserAuthenticationRequired(true)` is never called** — the key remains usable even when the device is locked.
   `setUnlockedDeviceRequired`, `setIsStrongBoxBacked` and `setAttestationChallenge` are also unused. This makes
   decrypting the blob easier under physical access / ADB / root.
3. **The IV is appended to the end of the ciphertext** (`arraycopy(bArr, ..., 12)`) — formally non-standard and it
   obscures the position of the GCM tag, inviting faulty implementations (e.g. unauthenticated verification).
4. **The same encryption class is used by both `OneTapLoginTokenProvider` and `AccountInfoProvider` for the same
   Keva key (`ONE_TAP_LOGIN_TOKEN_PROVIDER` / `BLOB`)** — if the key identity (`this.LIZ`) is the same, nonce reuse
   stops being theoretical.

**Attack scenario:**

1. The attacker (root/ADB access or a privileged context on the same device) reads the Keva `BLOB` values repeatedly.
2. Because of `setRandomizedEncryptionRequired(false)`, the nonces of two ciphertexts under the same key are compared.
3. On a nonce collision the GCM confidentiality/integrity properties break → `id_token`, `device_secret` and the
   **DPoP private key** are obtained in cleartext.

**Impact:** cleartext capture of every OIDC session secret stored on the device; ability to forge token blobs
(integrity loss).

**Recommendation:**
- Use **`setRandomizedEncryptionRequired(true)`** (the default and secure behaviour) so GCM nonces are forced to be
  randomly generated by the Keystore.
- Add `setUserAuthenticationRequired(true)` + `setUnlockedDeviceRequired(true)`; where possible use
  `setIsStrongBoxBacked(true)` and `setAttestationChallenge(...)` for hardware-level protection and attestation.
- Store the IV in a separate, explicitly defined field (e.g. first 12 bytes IV, remainder ciphertext+tag — standard layout).
- Derive a distinct key per user/session; bound the lifetime of any single key.

---

### 🔴 FINDING-05 — `allowBackup="true"` + missing `dataExtractionRules`: full data backup on Android 12+

**Severity: HIGH | CVSS v3.1: 7.1 — AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N**
**CWE-530 (Exposure of Backup File to an Unauthorized Control Sphere), CWE-359**

**Evidence — `AndroidManifest.xml`:**

```xml
<application
    android:allowBackup="true"
    android:fullBackupContent="@7F150009"
    android:dataExtractionRules="MISSING (not defined)"
    android:backupAgent="com.ss.android.ugc.aweme.AutoBackupAgent"
    android:usesCleartextTraffic="true"
    android:requestLegacyExternalStorage="true"
    ... >
```

**Evidence — `res/au/i.xml` (`fullBackupContent` `@7F150009`):**

```xml
<full-backup-content>
  <include domain="sharedpref" path="tpc_sp.xml"/>
</full-backup-content>
```

**Issue:**

This configuration produces **two completely different security behaviours depending on Android version**:

- **Android 11 and below:** `fullBackupContent` applies → only `tpc_sp.xml` is backed up. Token blobs, Keva files
  and session cookies are out of scope. **This part is correct.**
- **Android 12 (API 31) and above:** `android:dataExtractionRules` is **not defined**. Under Android 12+ semantics,
  when `dataExtractionRules` is absent **`android:fullBackupContent` is IGNORED for cloud backup and device-to-device
  (D2D) transfer**, and **the app's entire data set falls into backup/transfer scope by default.**

This is the **most insidious and effective** configuration error found in this version: the protection the developers
provided via `fullBackupContent` is **effectively void on the majority of today's devices.**

**Sensitive data that may fall into backup scope (Android 12+):**

| Data | Location |
|---|---|
| `ONE_TAP_LOGIN_TOKEN_PROVIDER` / `BLOB` (encrypted OIDC token + DPoP private key) | Keva |
| `key_account_info` | SharedPreferences `account_sec_share_data` |
| `device_migrate_ticket`, `user_ids`, `oidc_android_client_package_sigs`, `oidc_android_package_to_auth_sigs` | Keva |
| Session cookies (`sessionid`, `sid_tt`, `sid_guard`, `uid_tt`, `tt_csrf_token`, `ttwid`, `odin_tt`) | WebView data dir / CookieManager |
| Device ID (DID) | AppLog / SharedPreferences |

**Attack scenario:**
```bash
adb backup -f tiktok_backup.ab -apk com.zhiliaoapp.musically
```
or (on a device with root/ADB and unlocked screen):
```bash
adb shell "bu backup com.zhiliaoapp.musically"
```
On an Android 12+ target the resulting backup contains Keva files, SharedPreferences and WebView session data. The
backup can be restored to an attacker-controlled device with `adb restore` or analysed directly. For encrypted blobs
the weaknesses in FINDING-04 (no user-authentication requirement, GCM nonce control) ease decryption.

**Impact:** exfiltration of all session/identity data via backup; persistent account takeover in device-change, lost
device or shared device scenarios.

**Recommendation:**
- Set `android:allowBackup="false"` (the primary and most robust fix).
- If backup is a business requirement, **always declare `android:dataExtractionRules="@xml/data_extraction_rules"`**
  and, in **both** `<cloud-backup>` and `<device-transfer>`, **include only explicitly required files** and exclude
  everything else:
  ```xml
  <data-extraction-rules>
    <cloud-backup disableIfNoEncryptionCapabilities="true">
      <exclude domain="root" path="."/>
      <exclude domain="file" path="."/>
      <exclude domain="database" path="."/>
      <exclude domain="sharedpref" path="."/>
      <exclude domain="external" path="."/>
    </cloud-backup>
    <device-transfer>
      <exclude domain="root" path="."/>
      <exclude domain="file" path="."/>
      <exclude domain="database" path="."/>
      <exclude domain="sharedpref" path="."/>
    </device-transfer>
  </data-extraction-rules>
  ```
- Also block sensitive files explicitly inside `AutoBackupAgent`.

---

### 🔴 FINDING-06 — Unverified custom-scheme deep links: OAuth/OIDC code theft and payment-flow capture

**Severity: HIGH | CVSS v3.1: 8.1 — AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N**
**CWE-939 (Improper Authorization in Handler for Custom URL Scheme), CWE-601**

**Evidence — `AndroidManifest.xml` (all `exported="true"` + `BROWSABLE` + no `autoVerify`):**

| Component | Scheme | Note |
|---|---|---|
| `com.ss.android.ugc.aweme.deeplink.DeepLinkActivityV2` | `snssdk1180://`, `musically://`, `snssdk1233://`, `tiktok://`, `snssdkonly1233://`, **`snssdkotl1233://`** | **OTL = One Tap Login** |
| `com.bytedance.pipo.checkout.sdk.internal.CheckoutActivity` | `snssdk1180://pipopay/payin_checkout`, `.../payin_checkout_bind` | **PAYMENT flow** |
| `com.bytedance.pipo.checkout.sdk.internal.PIManagementActivity` | `snssdk1180://pipopay/payin_pi_management` | Payment instrument (PI) management |
| `com.braintreepayments.api.BraintreeDeepLinkActivity` | `com.zhiliaoapp.musically.braintree.deeplinkhandler://` | Braintree payment deep link |
| `net.openid.appauth.RedirectUriReceiverActivity` | `com.googleusercontent.apps.REDACTED://` | **OAuth redirect** |
| `com.ss.android.ugc.aweme.music.addtodsp.auth.RedirectUriReceiverActivity` | `com.googleusercontent.apps.REDACTED://`, `REDACTED://` | OAuth redirect |
| `com.kakao.sdk.auth.AuthCodeHandlerActivity` | `kakaoREDACTED://oauth` | **OAuth code** |
| `com.bytedance.android.live.wallet.webapk.WebApkTrampolineActivity` | `ttwebapktrampoline://` | **Wallet trampoline** |
| `com.ss.android.sdk.activity.BootstrapActivity` | `snssdk0://` | SDK bootstrap |

**Issue:**

The app declares `android:autoVerify="true"` and `assetlinks.json` for HTTPS App Links (this part is correct) —
**but none of the custom schemes above carry `autoVerify`.** Custom schemes are subject to **no ownership
verification** on Android; any third-party app can register the same scheme in its own manifest.

Consequently, a malicious app on the same device can register intent filters for these schemes and **hijack
(scheme hijacking)** the redirects the user triggers from a browser or link.

**Attack scenarios:**

**(A) OAuth authorization-code theft:**
1. The attacker app registers the `com.googleusercontent.apps.REDACTED://` scheme in its manifest.
2. The user starts "Sign in with Google"; TikTok's authorization code is redirected to that scheme.
3. Android shows a chooser because several apps match; the attacker app presents a similar name/icon to look like "TikTok".
4. The authorization code is delivered to the attacker → **the attacker uses the code on their own account or
   exchanges it for an access token** → account takeover.

**(B) Payment deep-link hijacking (PipoPay / Braintree):**
```bash
adb shell am start -a android.intent.action.VIEW \
  -d "snssdk1180://pipopay/payin_checkout?amount=1000&order_id=ATTACKER_ORDER"
```
or:
```bash
adb shell am start -a android.intent.action.VIEW \
  -d "com.zhiliaoapp.musically.braintree.deeplinkhandler://braintree/callback?nonce=FAKE_NONCE"
```
- `CheckoutActivity` / `PIManagementActivity` / `BraintreeDeepLinkActivity` can be triggered with unvalidated
  parameters → risk of **fake payment flow, payment-instrument manipulation, callback nonce/token forgery.**

**(C) OTL (One Tap Login) intent injection:**
```bash
adb shell am start -a android.intent.action.VIEW \
  -d "snssdkotl1233://<attacker-controlled-parameters>" \
  -n com.zhiliaoapp.musically/com.aweme.account.login.OTLIntentHandlerActivity
```
`OTLIntentHandlerActivity` is `exported="true"`, `launchMode="singleTop"` with a separate `taskAffinity`
(`com.zhiliaoapp.musically.otl`) → this enables a **login CSRF / token fixation** flow.

**Impact:** theft of OAuth/OIDC credentials, account takeover, payment-flow manipulation, redirection of the user into
a fake payment flow.

**Recommendation:**
- Use **HTTPS App Links (verified)** or **PKCE + claimed "https" redirect URI** for OAuth/OIDC redirects instead of
  custom schemes.
- If custom schemes are unavoidable (Android 12+ has no `autoVerify` for them), then on intent receipt:
  - **Strictly validate every URI parameter** (signature/HMAC, nonce, state, TTL, single use).
  - Check `Referrer` / `getCallingActivity()` / `getLaunchedFromPackage()`.
  - Payment deep links must operate **only with signed, single-use, server-validated parameters**; validate `nonce`
    server-side.
- Use `exported="false"` + a signature-protected trampoline for `CheckoutActivity`, `PIManagementActivity`,
  `BraintreeDeepLinkActivity`.
- Remove login-related schemes such as `snssdkotl1233` from `DeepLinkActivityV2` or bind them to signature verification.

---

### 🔴 FINDING-07 — `WebApkTrampolineActivity`: empty `taskAffinity` enables task hijacking (StrandHogg) on a wallet flow

**Severity: HIGH | CVSS v3.1: 7.3 — AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N**
**CWE-1021 (Improper Restriction of Rendered UI Layers), CWE-926**

**Evidence — `AndroidManifest.xml`:**

```xml
<activity
    android:name="com.bytedance.android.live.wallet.webapk.WebApkTrampolineActivity"
    android:exported="true"
    android:taskAffinity=""                     <!-- ← EMPTY taskAffinity -->
    android:launchMode="NONE">
    <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="ttwebapktrampoline"/>
    </intent-filter>
    <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW"/>
        <data android:scheme="https" android:host="www.tiktok.com"
              android:pathPrefix="/unified-wallet/trampoline"/>
    </intent-filter>
</activity>
```

**Issues:**

1. **`android:taskAffinity=""` (empty string)** — the classic task-hijacking weakness (StrandHogg / CVE-2019-2174
   family) that allows the activity to **join any task**. A malicious app on the same device can place this activity in
   its own task and show the user **a fake interface that appears to belong to TikTok** (task-based phishing rather
   than overlay).
2. **The activity drives the wallet flow** (`/unified-wallet/trampoline`) — i.e. authentication, balance, payment or
   withdrawal steps pass through this trampoline. A fake interface carries a high risk of **credential / payment-data
   harvesting.**
3. Being `exported="true"` and `BROWSABLE` means the activity can be triggered from **any page in a browser.**

**Attack scenario:**
1. The attacker app sets its `taskAffinity` equal to TikTok's package and drags `WebApkTrampolineActivity` into its task.
2. When the user taps a wallet/payment link, a fake "TikTok Wallet" screen is rendered inside the attacker app's task.
3. The user is asked for a password, SMS code or payment details.

**Impact:** phishing theft of user credentials and payment data; takeover of wallet balance / payment methods.

**Recommendation:**
- **Remove** `android:taskAffinity=""`; give the activity a unique, app-specific `taskAffinity`.
- Set `exported="false"` and route required redirects through a signature-verified internal dispatcher.
- Enforce task isolation with `android:launchMode="singleInstance"` or `singleTask`.
- Apply **`android:filterTouchesWhenObscured="true"`** and `FLAG_SECURE` (blocks screenshots/remote viewing) on
  sensitive wallet/payment screens.
- Have the activity validate the source of the incoming intent (`getLaunchedFromPackage()`) and warn the user on
  suspicious origins.

---

### 🔴 FINDING-08 — `SecShareDataProvider`: account data stored in `AccountManager` and cleartext `SharedPreferences`

**Severity: HIGH | CVSS v3.1: 7.1 — AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N**
**CWE-312 (Cleartext Storage of Sensitive Information), CWE-926**

**Evidence — `X.09um` (`SecShareDataWriteManager`, decompiled):**

```java
public static void LIZIZ(final Context context, final String str) {
    ...
    final String LLJJJJ = "key_account_info";
    ...
    AccountManager accountManager = AccountManager.get(context2);
    Account[] accountArrLIZIZ = 03SP.LIZIZ(accountManager, packageName, ...);
    for (Account account : accountArrLIZIZ) {
        AccountManager.get(context2).setUserData(account, "key_account_info", str);  // ← AccountManager
    }
    ...
    038m.LIZJ(0, C001804Eq.LIZ(context).LIZ, "account_sec_share_data")
        .edit().putString("key_account_info", str).apply();                          // ← CLEARTEXT SP
}
```

**Evidence — `SecShareDataProvider.java`:**

```java
public static Cursor LIZIZ(SecShareDataProvider p, Uri uri) {
    if (!09um.LIZ(p.getCallingPackage())) return null;    // signature check
    ...
    String string = 038m.LIZJ(0, p.LL.LIZ, "account_sec_share_data").getString(str, "");  // ← read
    MatrixCursor matrixCursor2 = new MatrixCursor(new String[]{str});
    matrixCursor2.newRow().add(str, string);
    return matrixCursor2;
}
```

**Issues:**

1. **`key_account_info` is written to `SharedPreferences "account_sec_share_data"` in CLEARTEXT.** While the rest of
   the app encrypts tokens with AES/GCM (see FINDING-04), this data is stored unencrypted — an inconsistent security
   policy.
2. **The same data is written to the system account manager via `AccountManager.setUserData()`.** AccountManager user
   data becomes reachable by system components depending on account type and signature relationships.
3. `SecShareDataProvider` is **`exported="true"` in the manifest with no `readPermission` declared**
   (`android:authorities="com.zhiliaoapp.musically.SecShareProviderAuthority"`). Access depends solely on `09um.LIZ()`:
   ```java
   if (!LIZIZ) { ... return false; }                  // closed unless initialized
   if (... && 03Uv.LJJJJJL(str, LIZ.LIZ.keySet())) {  // allowed package list
       String strLIZ = 1EPi.LIZ(...signatures[0]);    // signature hash
       ... Intrinsics.LJI(lowerCase2, lowerCase) ...  // comparison
   }
   ```
   The allowed package→signature map lives in `C071709uo.LIZ` and is initialized as an **empty map**
   (`AnonymousClass0349.LJII()` → `03qO.LL`). This shows the default behaviour is **fail-closed** (positive) — but the
   map is populated at runtime (`09um.LIZIZ(context, str)`) from **external data**; once populated the scope widens.
4. **`insert()` does nothing yet the provider is marked `exported="true"`** — unnecessary attack surface.

**Impact:** cleartext storage of account information; readability by attackers with root/ADB/backup access or by
system components; risk of exposure to third-party apps if the allowed-package list is misconfigured.

**Recommendation:**
- Encrypt `key_account_info` with AES/GCM as well (together with the FINDING-04 fixes); preferably never write it to
  disk, keep it in memory.
- Set `exported="false"` for `SecShareDataProvider`, or declare `readPermission`/`writePermission` at `signature` level.
- Remove the unused `insert()`/`update()`/`delete()` paths entirely.
- Prefer hardware-backed Keystore over `AccountManager.setUserData()`; do not use user data for sensitive values.

---

### 🔴 FINDING-09 — `TiktokAuthService`: exported `AccountAuthenticator` service without permission

**Severity: HIGH | CVSS v3.1: 7.4 — AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N**
**CWE-926, CWE-287**

**Evidence — `AndroidManifest.xml`:**

```xml
<service
    android:name="com.ss.android.ugc.trill.account.TiktokAuthService"
    android:exported="true">                     <!-- ← no permission! -->
    <intent-filter>
        <action android:name="android.accounts.AccountAuthenticator"/>
    </intent-filter>
</service>
```

**Issue:**

The `AccountAuthenticator` service is **declared `exported="true"` with no `android:permission`**. In Android's
`AccountManager` framework, once an authenticator service is exported, other applications can call **`AccountManager`
APIs** for that account type and trigger the functions the authenticator exposes.

This creates the following risks:
1. **Account information disclosure:** a malicious app can call `AccountManager.getAccountsByType()` / `getUserData()`
   for the TikTok account type and learn account metadata (user name, account name, token presence).
2. **Fake authenticator / account injection:** if the attacker registers their own `AccountAuthenticator` for the same
   account type, they can show a fake sign-in screen that asks the user for credentials (**credential phishing**).
3. **Triggering the token-request flow:** `AccountManager.getAuthToken()` calls can be triggered through the authenticator.

The manifest also declares `android.accounts.AccountAuthenticator` meta-data resources (`@7F150008`, `@7F15000F`) and a
`SyncAdapter` (`@7F150011`); if those components are exported they add further surface.

**Impact:** account-information disclosure, credential harvesting through a fake sign-in screen, the first step of an
account-takeover chain.

**Recommendation:**
- Set `android:exported="false"` for `TiktokAuthService`.
- If exporting is mandatory, define a **custom `signature`-level permission** for the account type and protect it via
  `android:permission`.
- Verify the caller in every operation the authenticator exposes using `Binder.getCallingUid()` +
  `PackageManager.checkSignatures()`.
- Review `android:accountType` and `customTokens` settings in the `account_authenticator` XML resources.

---

### 4.1 Additional findings (Medium)

### 🟡 FINDING-10 — Hardcoded third-party API keys and OAuth client identities in the manifest

**Severity: MEDIUM | CVSS v3.1: 5.3 — AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N**

The `AndroidManifest.xml` `<meta-data>` fields contain the following constant values (redacted here):

| Key | Value | Risk |
|---|---|---|
| `com.google.android.geo.API_KEY` | `REDACTED` | Maps API quota abuse, billing inflation |
| `com.google.android.gms.ads.APPLICATION_ID` | `REDACTED` | Ad identity (information disclosure) |
| `com.facebook.sdk.ClientToken` | `REDACTED` | Facebook Graph API access |
| `TTOPEN_SDK_NEWSARTICLE_CLIENT_KEY` | `REDACTED` | Open SDK client key |
| `APPKEY` | `REDACTED` | Application key |
| `com.oplus.ocs.systemstability.AUTH_CODE` / `com.coloros.ocs.*.AUTH_CODE` / `com.oplus.ocs.media.AUTH_CODE` | `REDACTED` (long signed blobs) | OEM service authorization codes |
| Google OAuth client IDs | `REDACTED` (4 client IDs) | OAuth client identities (see FINDING-06) |
| Kakao OAuth scheme | `REDACTED` | OAuth client identity |

Additional observations from the DEX files:

- `-----BEGIN EC PRIVATE KEY-----` and `-----BEGIN PRIVATE KEY-----` headers (2 matches) — **see the correction below.**
- Cleartext (HTTP) endpoints: `http://sami-sg.tiktokv.com/internal`, `http://sami-va.tiktokv.com/internal`,
  `http://webcast-mp-sg.tiktokv.com`, `http://zero-rating.tiktok.com`.
- Domain assessed as internal: `https://effect.local.tiktokv.com` (`.local` internal-network naming pattern).

> **Second-pass correction:** the two `-----BEGIN EC PRIVATE KEY-----` / `-----BEGIN PRIVATE KEY-----` matches are
> **false positives — closed.** Both are adjacent string-table constants in `classes36.dex` belonging to a PEM *header
> parser* (`…,shouldTrySmartLock:,time:,vids:,--,---,-----BEGIN EC PRIVATE KEY-----,-----BEGIN PRIVATE KEY-----,-----BEGIN PUBLIC K…`).
> They are **not followed by a key body, DER or PKCS#8 blob**. A sweep of all dex files + assets for
> AKIA/AIza/GitHub/Slack/Stripe/SendGrid/Sentry/Mapbox/Firebase-server-key/`user:pass@` returned **zero real
> credentials**. Details in §5.

**Recommendation:** restrict API keys (Android signature restriction + API restriction + quota limits); replace
`http://` endpoints with `https://`; remove `.local` internal addresses from production builds.

---

### 🟡 FINDING-11 — Other exported components with security relevance

**Severity: MEDIUM | CVSS v3.1: 5.0–6.5**

| Component | Status | Risk |
|---|---|---|
| `com.ss.android.ugc.aweme.crash.cp.ExportedShellProvider` | `exported=true`, **no permission**, 3 authorities (`ttreferrer`, `drama.ttreferrer`, `preinstall.attribution`) | ~~Injection~~ → **ESCALATED: FINDING-12** — unauthenticated *read* + SQL injection |
| `com.ss.android.ugc.aweme.livewallpaper.WallPaperDataProvider` | `exported=true`, `permission=signature` ✓ | Allowed (good), but `grantUriPermissions` undefined |
| `com.ss.android.ugc.aweme.share.SystemShareActivity` | `exported=true`, `SEND`/`SEND_MULTIPLE`, **no permission** | Malicious content/message injection (with user consent) |
| `com.ss.android.ugc.aweme.share.linkshare.OpenLinkShareActivity` / `OpenLinkShareMainActivity` | `exported=true`, custom actions (`com.tiktok.opensdk.share.LINK`, `...PROXY_LINK_SHARE`), **no permission** | Abuse of the Open SDK share flow, fake link sharing |
| `com.ss.android.message.NotifyService` | `exported=true`, `com.ss.android.message.action.PUSH_SERVICE`, **no permission** | Triggering fake push messages, notification manipulation |
| `com.ss.android.ugc.aweme.cubes.engage.EngageBroadcastReceiver` | `exported=true`, `com.google.android.engage.action.PUBLISH_RECOMMENDATION`, **no permission** | Fake recommendations / content injection via Google Engage |
| `com.appsflyer.MultipleInstallBroadcastReceiver` / `SingleInstallBroadcastReceiver` | `exported=true`, `com.android.vending.INSTALL_REFERRER`, **no permission** | Install-attribution fraud |
| `com.ss.android.ugc.tiktok.samsungfinder.SamsungSearchTikTokBrowserService` | `exported=true`, `MediaBrowserService`, **no permission** | Information disclosure / abuse through the media browser service |
| `com.byted.cast.usbsource.usbdisplaysource.UsbSourceActivity` / `UsbSourceProxyActivity` | `exported=true`, `launchMode=3` | External triggering of the USB screen-mirroring flow |
| `com.google.android.play.core.assetpacks.SessionStateBroadcastReceiver` | `exported=true`, `permission=INSTALL_PACKAGES` (system permission) ✓ | Allowed (good) |
| `com.ss.android.ugc.aweme.shortvideo.ui.VideoRecordPermissionActivity` | `exported=true`, `com.ss.intent.action.redirect.record`, **no permission** | External triggering of the camera/record permission flow |
| `com.zhiliaoapp.musically.openauthorize.AwemeAuthorizedActivity` | `exported=true`, `taskAffinity=com.zhiliaoapp.musically.authorize`, `launchMode=1` | Authorization-flow manipulation |
| `com.aweme.account.login.OTLIntentHandlerActivity` | `exported=true`, `taskAffinity=com.zhiliaoapp.musically.otl`, `launchMode=1` | One Tap Login intent injection (see FINDING-06) |

**Recommendation:** apply `exported="false"` or a `signature`-level custom permission to each component; validate the
source of incoming intents (`getCallingPackage()`/`getLaunchedFromPackage()` + signature check).

---

### 🟡 FINDING-12 — `ExportedShellProvider` → `PreinstallAttributionProvider`: unauthenticated attribution-database read + SQL injection `[NEW / ESCALATED]`

**Severity: MEDIUM-HIGH | CVSS v3.1: 4.0–5.5 (estimate) — AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N**
**CWE-926 (Improper Export of Android Application Components), CWE-89 (SQL Injection), CWE-200**
**Status: CONFIRMED (code) / HIGH (runtime reachability inferred from manifest) | Source: A1**

This finding emerged from verifying, at code level, the single row that appeared in pass 1 as *"attribution data
injection"*. It is not injection — it is **unauthenticated READ + SQL injection**.

#### Chain — all three links verified in code

**Link 1 — Manifest: component exported without permission**
```xml
<provider
    android:name="com.ss.android.ugc.aweme.crash.cp.ExportedShellProvider"
    android:exported="true"
    <!-- no android:readPermission, no android:permission, no path-permission -->
    android:authorities="com.zhiliaoapp.musically.provider.ttreferrer
        ;com.zhiliaoapp.musically.provider.drama.ttreferrer
        ;com.zhiliaoapp.musically.preinstall.attribution" />
```
*(Native class name `ExportedShellProvider`; the dispatcher code lives in `AbstractShellProvider`, `X/045y`, classes2.dex.)*

**Link 2 — Dispatcher: never looks at the caller**
`X.AbstractC2500045y` (`com.ss.android.ugc.aweme.crash.cp.AbstractShellProvider`) forwards **all** of
`query / insert / delete / update / bulkInsert / applyBatch / openFile / openAssetFile` to the target provider
**without any authorization**:

```java
// AbstractC2500045y.query(...)
ContentProvider LJI = LJI(uri2);            // authority -> target provider (ConcurrentHashMap)
if (LJI != null) {
    LIZIZ(uri2);
    cursor = LJI.query(uri2, strArr3, str3, strArr4, str4);   // direct forwarding
}
// AbstractC2500045y.LJI(Uri)
public ContentProvider LJI(Uri uri) {
    return (ContentProvider) ((ConcurrentHashMap) this.LL).get(uri.getAuthority());
}
```

> `getCallingPackage()`, `Binder.getCallingUid()`, `checkSignatures` — **none of them.**

Which providers may be attached is a hard-coded allow-list (`X/07Yq.LJII`, classes5.dex):
`DramaTTReferrerProvider`, `TTReferrerForLemon8Provider`, `MlKitInitProvider`,
`WsChannelMultiProcessSharedProvider`, `TTLiveFileProvider`, **`PreinstallAttributionProvider`**,
`AuthTokenMultiProcessSharedProvider`.

**Link 3 — Target provider: ZERO validation**
`com.bytedance.preinstall.attribution.provider.PreinstallAttributionProvider` (classes3.dex) neither calls
`getCallingPackage()` nor checks signatures or UIDs:

```java
public static Cursor LIZ(PreinstallAttributionProvider p, Uri uri, String[] projection,
                         String selection, String[] selectionArgs, String sortOrder) {
    UriMatcher m = new UriMatcher(-1);
    m.addURI(p.getContext().getPackageName() + ".preinstall.attribution", "preload_info", 1);
    String table = (m.match(uri) == 1) ? "preinstall_tb" : null;     // null when unmatched
    SQLiteDatabase db = new C03401EGx(p.getContext()).getWritableDatabase();
    return db.query(table, projection, selection, selectionArgs, null, null, sortOrder, null);
}                                                                    // ↑ caller-controlled
```

`projection` **and** `selection` come straight from the caller; `SQLiteDatabase.query` appends `selection` to the
WHERE clause → **SQL injection**. Schema (`X/1EGx`, classes36.dex, DB `preinstall_attribution.db` v2):

```
preinstall_tb(id, preinstall_channel_af, preinstall_campaign_af, preinstall_channel_tt,
              system_file_channel, file_path, name_in_manifest, install_referrer,
              app_channel, apk_first_install_time, apk_last_update_time,
              is_factory_uninstall, preinstall_method, df_code)
```

#### Proof of concept — any app or adb, no permissions, no user interaction

```bash
adb shell content query \
  --uri content://com.zhiliaoapp.musically.preinstall.attribution/preload_info \
  --projection "*"
```
```java
// From another app:
getContentResolver().query(
    Uri.parse("content://com.zhiliaoapp.musically.preinstall.attribution/preload_info"),
    null, null, null, null);        // the whole attribution / install-referrer table
```

**Also:** on the same authority with an empty/unknown path, `table = null` leads to `db.query(null, …)` → an
in-app error/DoS surface (low).

#### Impact
- **Disclosure to any co-resident app:** pre-install attribution data (AF channel+campaign, TT channel,
  `install_referrer`, `app_channel`, factory-uninstall flag) → competitive/marketing intelligence and privacy leak.
- **Unauthenticated SQL injection:** arbitrary `SELECT` against an app-private database (UNION can reach other tables;
  no writes — `insert/update/delete` are no-ops in this provider).
- Because it is a manifest gap, it **cannot be fixed without a version update** → the exploitable window is wide.

#### Why are sibling providers protected but this one is not?
The two providers behind the same shell **do verify**:
- `DramaTTReferrerProvider` → `getCallingPackage()` + SHA-256 signature whitelist (Keva `pinedrama_tt_referrer`,
  key `app_signature_list`); returns `null` on mismatch.
- `TTReferrerForLemon8Provider` → package allow-list (`com.bd.nproject` = LEMON8, `com.ss.android.ugc.spark` = NOTES)
  + signature whitelist (Keva `keva_app_signature_list`).

`PreinstallAttributionProvider` **falls outside** these patterns — a missed configuration.

#### Recommendation
1. Set `android:exported="false"` on `ExportedShellProvider`, **or** add a `signature`-level
   `android:readPermission` / `path-permission`.
2. Apply the `DramaTTReferrerProvider.LIZIZ()` pattern inside `PreinstallAttributionProvider`:
   `getCallingPackage()` + `PackageManager.checkSignatures()`; verify via the `Binder.getCallingUid()` +
   `getPackagesForUid()` chain.
3. **Fail closed** on unknown URI paths (`table == null` → return `null`, do not query).
4. Bind `projection` to a column whitelist and never pass `selection` through (fixed WHERE or `selectionArgs` with a
   fixed skeleton).
5. Add a central caller check in the dispatcher (protects all shell providers in one place).

**Evidence files:** `deep/01_inventory.txt` (PROVIDERS), `deep/out1/sources/com/ss/android/ugc/aweme/crash/cp/ExportedShellProvider.java`,
`deep/out1/sources/X/AbstractC2500045y.java`, `deep/out1/sources/X/C019107Yq.java`,
`deep/out1/sources/com/bytedance/preinstall/attribution/provider/PreinstallAttributionProvider.java`,
`deep/out1/sources/X/C03401EGx.java`.

---

### 🔵 FINDING-13 — Amazon Appstore API-key JWT (including signing-certificate digests) in `assets/api_key.txt` `[NEW]`

**Severity: LOW | CVSS v3.1: 3.1 (estimate) — AV:L/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N**
**CWE-312 (Cleartext Storage of Sensitive Information), CWE-798 (Hardcoded Credentials)**
**Status: CONFIRMED | Source: A1**

`assets/api_key.txt` (1,350 bytes) holds an RS256 JWT. Decoded payload (values redacted):

```json
{"ver":"3",
 "endpoints":{"authz":"https://www.amazon.com/ap/oa",
              "tokenExchange":"https://api.amazon.com/auth/o2/token"},
 "clientId":"REDACTED","appFamilyId":"REDACTED","appVariantId":"REDACTED",
 "appSigSha256":"REDACTED","appSig":"REDACTED",
 "pkg":"com.zhiliaoapp.musically","iss":"Amazon","type":"APIKey",
 "id":"REDACTED","iat":"REDACTED"}
```

#### Why it is a finding (and why it is low)
- This is **not a bearer secret** (Amazon signs it, not the app) — on its own it does not lead to account takeover.
- However: it is the Appstore LWA/DRM descriptor and it **publishes both signing-certificate digests** of the app
  (`appSigSha256`, `appSig`). This is useful for clone/repack detection bypasses and for Amazon-specific DRM flows.
- The file sits in the **global asset set**: it ships in the Google Play build too (no variant separation).
- Pass 1's manifest key table (FINDING-10) missed it because it only swept the manifest.

#### Recommendation
Strip the file from non-Amazon flavors or move it into the Amazon build variant; fetch it at runtime where possible.
If publishing the certificate digests is an accepted design decision, document it.

#### Additional observation (same section) — AES/ECB with a runtime key
On the APM6/SDKMONITOR response-decode path (`X.0sUz` → *"NetworkHelper->decodeData"*, and `X.0sUa.LIZ`, classes26.dex):

```java
SecretKeySpec k = new SecretKeySpec(str.getBytes(), "AES");
Cipher c = Cipher.getInstance("AES/ECB/NoPadding");
c.init(Cipher.DECRYPT_MODE, k);
new String(c.doFinal(Base64.decode(blob, 0))).replaceAll("\\$+$", "");
```

ECB = deterministic ciphertext, no IV, no integrity tag, key length unvalidated (`getBytes()` not 16/24/32 → silent
failure), padding emulated by stripping trailing `$` → **CWE-327**. The scope is telemetry/monitoring responses only,
so impact is low, but it is a textbook example in shipping code.
**Recommendation:** AES-GCM + derived key + authenticated payload.

---

## 5. Closed / Corrected Claims (pass 1 → pass 2)

| # | Pass-1 claim | Pass-2 result | Evidence |
|---|---|---|---|
| 1 | FINDING-10: `BEGIN EC PRIVATE KEY` found in dex, possibly embedded key material | **CLOSED — benign** | `classes36.dex` PEM header parser constants; no key body; zero real credentials across 58 dex + assets |
| 2 | FINDING-11: `ExportedShellProvider` → "attribution data injection" | **ESCALATED → FINDING-12** | Dispatcher `AbstractShellProvider` performs no caller check; `PreinstallAttributionProvider` performs no validation at all |
| 3 | FINDING-01: "the app may enforce pinning, which is overridable" | **REVISED** | No pin set in any dex → effectively no pinning + CT disabled |
| 4 | FINDING-05: backup posture | **REFINED** | `android:fullBackupOnly="true"` also set (full backup only, not key/value). The Android 12+ `dataExtractionRules` gap still applies |

---

## 6. Negative Results (checked — correctly implemented)

| Check | Result |
|---|---|
| WebView file access / JS bridge hardening | `allowFileAccess(false)`, `allowContentAccess(false)`, `allowUniversalAccessFromFileURLs(false)`, `allowFileAccessFromFileURLs(false)` applied across `X/1RKr`, `X/1RKs`, `X/1RKt`, `X/1RKa`, `X/1RKu` (classes35/41/43). One residual: Lynx WebView `X/1RKw` uses `setMixedContentMode(0)` (**MIXED_CONTENT_ALWAYS_ALLOW**) and exposes a JS bridge on it (`"LynxWebViewBridge"`, a single `@JavascriptInterface onMessageReceived(String)`) — unnecessary but low risk (FINDING-13 / additional observation). |
| `onReceivedSslError` handlers | 20+ instances reviewed in classes41/43: all call `super.onReceivedSslError()` (= cancel) or `sslErrorHandler.cancel()`. **No `handler.proceed()` anywhere** → no SSL-error bypass. |
| `FacebookContentProvider` (`exported=true`, no permission) | **Not exploitable in this build**: `openFile()` validates the path, rejects `..`, and then **unconditionally throws `FileNotFoundException`** — the file-sharing capability has been removed. Evidence: `deep/out2/sources/com/facebook/FacebookContentProvider.java` |
| `<provider android:authorities="…identifierprovider">` (no `android:name`) | Not a component — a `<queries>` package-visibility declaration. No real provider exists. |
| `assets/dynamic_feature_install/*.json` (dynamic code loading) | Metadata only (moduleName, packageName, className, soName, serviceKeys). **No URL, no checksum** — DF payloads are dex embedded in `.so` files inside the APK; there is no remote-code-fetch path here. |
| `SecShareDataProvider` default behaviour | The allowed package→signature map is initialised as an empty map → **fail-closed** (correct); however its population depends on external data (see FINDING-08). |

---

## 7. Positive / Correctly Implemented Security Controls

Controls identified during the analysis that are **correctly implemented**:

| Control | Status |
|---|---|
| APK signing (v1+v2+v3) and certificate integrity | ✅ Valid, certificate valid until 2040 |
| `android:debuggable` disabled in the release build | ✅ (`None` / false) |
| Custom permissions use `protectionLevel="signature"` | ✅ (`WRITE_OTL_TOKEN`, `wallpaper`, `PRF_INTERNAL`, `ATTRIBUTION_INFO`) |
| `android:autoVerify="true"` + `assetlinks.json` on HTTPS App Links | ✅ (`handle_all_urls` declared for `www.tiktok.com`) |
| `cleartextTrafficPermitted="false"` for ByteDance domains | ✅ (but base-config is `true` — see FINDING-01) |
| Token blob encrypted with AES-256-GCM + Android Keystore | ✅ (but configuration flaws — see FINDING-04) |
| Backup scope narrowed via `fullBackupContent` (Android 11−) | ✅ (but void on Android 12+ — see FINDING-05) |
| Obfuscation (ByteDance `mt.protector`, class names `X.0xxx`) | ✅ Comprehensive |
| Separate process usage (`:account`) | ✅ Partial isolation |
| Dedicated `AutoBackupAgent` for `allowBackup` | ⚠️ Present, but insufficient because of FINDING-05 |
| Domain-based HTTPS enforcement in network security | ⚠️ Partial (listed domains only) |

**Positive findings added in pass 2:**

| Control | Status |
|---|---|
| Native anti-hook / anti-dump layer | ✅ `libartshadowhook.so`, `libbytehook.so`, `libshadowhook.so`, `libmetasec_ov.so`, `liboecsec_ov.so`, `libnpth.so` (+`_dumper`/`_unwind`) — syscall-based anti-hook detected by APKiD |
| Anti-VM / emulator detection | ✅ `Build.MODEL/MANUFACTURER/FINGERPRINT/PRODUCT/BOARD/HARDWARE/TAGS`, `ro.kernel.qemu`, emulator file check, SIM/operator checks in 40+ dex files |
| Anti-debug | ✅ `classes32.dex`: `Debug.isDebuggerConnected()` |
| Integrity | ✅ Play Integrity API (classes14/18/46) + `integrity.properties` (client 1.1.0) |
| Signature-based provider protection (sibling providers) | ✅ `DramaTTReferrerProvider` → SHA-256 signature whitelist in Keva `pinedrama_tt_referrer`; `TTReferrerForLemon8Provider` → package allow-list (`com.bd.nproject` / `com.ss.android.ugc.spark`) + signature whitelist |
| Code/payload integrity | ✅ `mt.protector` (DexGuard) + native dex encryption (`libEncryptor.so`) + dex embedded in `.so` (`libdex_df_*.so`) |

---

## 8. Consolidated Remediation Plan

| # | Finding | Severity | Suggested window |
|---|---|---|---|
| 1 | FINDING-12 — `ExportedShellProvider` → unauthenticated `PreinstallAttributionProvider` read + SQLi **[NEW]** | 🟡 MEDIUM-HIGH | **7 days** |
| 2 | FINDING-02 — `OneTapLoginTokenProvider` missing `readPermission` + DPoP private-key leak | 🔴 CRITICAL | 7 days |
| 3 | FINDING-01 — Network Security Config (`overridePins`, cleartext, CT, **absence of any pin set**) | 🟡 MEDIUM (was CRITICAL) | 7 days |
| 4 | FINDING-05 — `allowBackup` + missing `dataExtractionRules` (Android 12+) | 🟠 HIGH | 14 days |
| 5 | FINDING-06 — Unverified custom-scheme deep links (OAuth + payments) | 🟠 HIGH | 14 days |
| 6 | FINDING-03 — `AccountInfoProvider` second token endpoint + `device_migrate_ticket` | 🟠 HIGH | 30 days |
| 7 | FINDING-04 — GCM `setRandomizedEncryptionRequired(false)` + missing user authentication | 🟠 HIGH | 30 days |
| 8 | FINDING-07 — `WebApkTrampolineActivity` empty `taskAffinity` (StrandHogg) | 🟠 HIGH | 30 days |
| 9 | FINDING-08 — `SecShareDataProvider` cleartext `key_account_info` | 🟠 HIGH | 30 days |
| 10 | FINDING-09 — `TiktokAuthService` exported `AccountAuthenticator` | 🟠 HIGH | 30 days |
| 11 | FINDING-10 — manifest API keys / cleartext endpoints | 🟡 MEDIUM | 60 days |
| 12 | FINDING-11 — other exported components (table) | 🟡 MEDIUM | 60 days |
| 13 | FINDING-13 — `assets/api_key.txt` (Amazon API-key JWT) + AES-ECB (+ Lynx mixed content) **[NEW]** | 🔵 LOW | 60 days |

---

## 9. Methodology, Tooling and Evidence

**Tools used:**
- **androguard 4.1.4** — manifest parsing, certificate inspection, resource (AXML/ARSC) resolution
- **jadx 1.5.1** (OpenJDK 17.0.21.1) — targeted DEX → Java decompilation (`--single-class`), downloaded into `tools/jadx` for pass 2
- **APKiD 3.2.0** — compiler/obfuscation/packing detection
- **Python 3.11** — custom DEX `class_def` parser (exact dex locating for a class), regex-based secret/token/crypto sweep, string-context extraction
- **lief 1.0.0** — native library analysis (partial)

**Analysis steps:**
1. APK zip structure extraction (26,624 entries, 58 dex).
2. AXML parsing of `AndroidManifest.xml`; dump of `exported`, `permission`, `intent-filter`, `taskAffinity`, `process` for every component.
3. Certificate and signing scheme (v1/v2/v3) verification.
4. Network Security Config and `fullBackupContent` XML resources converted from binary AXML to text.
5. Targeted regex sweep over 58 dex files: Google API key, OAuth client ID, AWS/JWT/GitHub/Slack/Stripe keys, private-key headers, HTTP endpoints, internal domains.
6. DEX `class_def` table parsing to pin the exact dex of target classes (`0tAo`, `09um`, `0DMD`, `0349`, `OneTapLoginTokenProvider`, `AccountInfoProvider`, `SecShareDataProvider`).
7. Decompiling critical classes one by one with jadx and reviewing them **at source-code level**.
8. Chained (chaining) evaluation of findings: manifest + code + resource triangle verification.

### 9.1 Tooling and steps added in pass 2

| Tool / step | Purpose |
|---|---|
| **jadx 1.5.1** (downloaded into `tools/jadx`, JDK 17.0.21.1) | Full decompilation of `classes26/35/41/43`; targeted `--single-class` on `classes3/4` |
| **Custom DEX `class_def` indexer** (`deep/04_classes.py`) | Indexed **all 499,904 classes** across 58 dex files into `deep/classnames.txt` (name → dex lookup) |
| **Native string + symbol scan** (`deep/02_native_scan.py`) | `libsscronet`, `libttboringssl`, `libmetasec_ov`, `libnpth`, `liboecsec_ov`, `libttcrypto` — pin/endpoint/PEM/integrity signals |
| **Extended secret scan** (`deep/03_secrets2.py`) | 58 dex + 616 asset files; 26 patterns with surrounding context |
| **Deep manifest dump** (`deep/01_inventory.py`) | Provider `path-permission`, `grant-uri-permission`, service/receiver/activity export inventory |
| Chain analysis | manifest → dispatcher → target provider call-path verification (FINDING-12) |

### 9.2 Evidence files (working artefacts — not deliverables)

**Pass 1:**

- `extracted/manifest_dump.txt` — full manifest component dump
- `extracted/secrets_scan.json` — first secret sweep
- `extracted/class_locations.json` — dex locations of target classes
- `extracted/deep_scan.txt` — file/pattern scan
- `extracted/token_context.txt`, `extracted/context_dump.txt` — dex string contexts
- `extracted/p0.txt` … `p12.txt` — source parts of the original consolidated document
- `decompiled/single/*.java` — `OneTapLoginTokenProvider` (30,400 B), `AccountInfoProvider` (14,100 B),
  `SecShareDataProvider` (6,592 B), `C0DMD` (4,456 B), `C46140tAo` (1,717 B), `C071509um` (4,676 B),
  `C071709uo`, `AnonymousClass0349`

**Pass 2:**

- `deep/01_inventory.txt` — provider/service/receiver/activity inventory + 616 asset candidate list
- `deep/02_native_scan.txt` — native string/symbol scan; `deep/strings_sscronet.txt`, `deep/strings_metasec.txt`
- `deep/03_secrets2.txt` — extended secret sweep (with context)
- `deep/classnames.txt` — 499,904 class × dex index
- `deep/out1/sources/…` — `ExportedShellProvider`, `AbstractC2500045y` (X/045y), `C019107Yq` (X/07Yq),
  `PreinstallAttributionProvider`, `C03401EGx` (X/1EGx), `DramaTTReferrerProvider`, `TTReferrerForLemon8Provider`
- `deep/out2/sources/com/facebook/FacebookContentProvider.java`
- `deep/src26`, `deep/src35`, `deep/src41`, `deep/src43` — full decompiled trees

---

## 10. Limitations and Intelligence Gaps (EEI)

### 10.1 Limitations

- The analysis is **static**; server-side verification mechanisms, rate limiting and server controls were not examined.
- No dynamic analysis (Frida/Objection) was performed on a live device; therefore the exploitability of some findings
  may change depending on runtime behaviour.
- Native libraries (`.so`) were not reverse-engineered deeply; pinning and crypto behaviour inside
  `libsscronet.so` / `libttboringssl.so` should be covered by a separate analysis.
- Obfuscation prevented full decompilation of some control flows (`/* JADX WARN */` and unreachable blocks exist).
- **CVSS scores are estimates based on static analysis**; they must not be treated as final without validation in a
  production environment.

**Limitations partially closed in pass 2:**

- *"Native library internals were not analysed deeply"* → `libsscronet`/`libttboringssl` were examined at symbol and
  string level (pinning API, bypass flag, failure path). No pin **set** was found.
- *"Control flows could not be fully decompiled"* → targeted decompilation of `classes3/4/26/35/41/43`; the provider
  chain (FINDING-12) was fully readable. Classes named `X/0xxx` remain illegible.

### 10.2 Intelligence gaps and collection plan

| Gap (EEI) | Required to close | Difficulty |
|---|---|---|
| Runtime reachability of FINDING-12 (does the lazy attach succeed for a third-party UID on first call?) | One command on a device: `adb shell content query …` | Easy |
| The actual pin set | Capture TNC config, or dynamically hook `Cronet_EngineParams_public_key_pins_add`; alternatively RE the callers of `StaticKeyPinningEnforcement` in `libsscronet.so` | Medium |
| Anti-hook and integrity logic in `libmetasec_ov.so` / `liboecsec_ov.so` / `libnpth_dumper.so` | Native RE (string table holds no URL/secret material; only syscall-based anti-hook markers) | Hard |
| Wallet/payment deep-link parameter validation (`snssdk1180://pipopay/*`, Braintree) | Decompile `CheckoutActivity` / `BraintreeDeepLinkActivity` + dynamic test with crafted intents | Medium |
| Server-side enforcement (rate limits, OTL token binding, DPoP proof validation) | Outside static scope | — |
| How the `assets/api_key.txt` JWTs are validated on the Amazon side | Amazon Appstore DRM documentation / dynamic testing | — |

---

## 11. Reproducibility Protocol

Exact commands for every claim. Tools: androguard 4.1.4, jadx 1.5.1, Python 3.11.9, JDK 17.0.21.1.

```powershell
cd K:\androidREVERSE
$env:JAVA_HOME="K:\androidREVERSE\tools\jdk17\jdk-17.0.21.1+2"
```

| Claim | Command |
|---|---|
| Object fact sheet (§1.2) | `python deep\01_inventory.py` |
| Provider inventory / `readPermission` gaps | `python deep\01_inventory.py` → section `PROVIDERS` in `deep/01_inventory.txt` |
| Class → dex index (499,904) | `python deep\04_classes.py` |
| FINDING-12 chain | `tools\jadx\bin\jadx.bat -d deep\out1 --no-res --single-class com.ss.android.ugc.aweme.crash.cp.ExportedShellProvider deep\dex\classes3.dex` and `--single-class com.bytedance.preinstall.attribution.provider.PreinstallAttributionProvider` |
| FINDING-12 dispatcher (no caller check) | `--single-class X.045y deep\dex\classes2.dex` → only `LJI(uri)` + forwarding inside `query()/insert()/delete()` |
| FINDING-12 allow-list | `--single-class X.07Yq deep\dex\classes5.dex` → `PreinstallAttributionProvider` inside `LJII()` |
| FINDING-12 SQL injection / schema | `--single-class X.1EGx deep\dex\classes36.dex` → `db.query(str4, projection, selection, …)` + `preinstall_tb` DDL |
| FINDING-13 Amazon JWT | `python -c "import zipfile;print(zipfile.ZipFile('com.zhiliaoapp.musically-48-4-2-android60.apk').read('assets/api_key.txt'))"` |
| AES-ECB | `tools\jadx\bin\jadx.bat -d deep\src26 --no-res deep\dex\classes26.dex` → `X/C26490sUz.java`, `X/C26250sUa.java` |
| Absence of a pin set | `python deep\02_native_scan.py` (libsscronet symbols) + 58 dex regex sweep (`pin-sha256`, `PublicKeyPins`, `certificatePinner`, `sha256/<b64>`) |
| WebView hardening | `deep/src41/sources/X/C59161RKr.java`, `C59211RKw.java` |
| No SSL-error bypass | grep `onReceivedSslError` in `deep/src41`, `deep/src43`: all `super()` / `cancel()` |
| FacebookContentProvider not exploitable | `tools\jadx\bin\jadx.bat -d deep\out2 --no-res --single-class com.facebook.FacebookContentProvider deep\dex\classes2.dex` |

**Runtime verification (requires a device — NOT PERFORMED):**

```bash
# FINDING-12 (non-destructive, no user interaction):
adb shell content query --uri content://com.zhiliaoapp.musically.preinstall.attribution/preload_info --projection "*"
```

---

## 12. Legal Notice and Responsible Disclosure

This report:
- Was prepared **solely** for the purpose of remediating the security weaknesses described.
- Analyses an APK obtained from a public distribution channel.
- Made **no unauthorized access attempt against any live system**; every finding rests on static file inspection.
- Sharing the findings with third parties may create **legal liability** under Turkish Law No. 5651, the relevant
  provisions of the Turkish Criminal Code, and international cybersecurity legislation.

**Recommended disclosure route:** submit through the ByteDance / TikTok security programme (Responsible Disclosure /
Bug Bounty) with this report marked **CONFIDENTIAL**. The submission should state explicitly that the findings have
not been exploited and that the report is informational only.

---

## Appendix A — Redaction scope summary

The following categories were redacted in this distribution copy and remain available only in the offline original:

1. All Google API keys and OAuth client IDs (Maps, GMS Ads, Google Sign-In, DSP auth).
2. Facebook SDK client token and Facebook app ID.
3. Kakao OAuth scheme/client key.
4. `TTOPEN_SDK_NEWSARTICLE_CLIENT_KEY`, `APPKEY`.
5. OEM (`oplus` / `coloros` / `heytap`) signed AUTH_CODE blobs.
6. Amazon Appstore API-key JWT fields: `clientId`, `appFamilyId`, `appVariantId`, `appSig`, `appSigSha256`, `id`, `iat`.

Everything else — architecture, class names, provider authorities, schemes, database schema, code snippets and attack
chains — is reproduced verbatim, because it is required to verify and remediate the findings.

---

## Appendix B — Document version

| Field | Value |
|---|---|
| Version | 2.0 (consolidated, English distribution copy) |
| Source parts | `extracted/p0.txt` … `extracted/p12.txt` (13 parts) + `TikTok_Derin_Analiz_RAPORU.md` |
| Finding count | 13 (pass 1: 11, pass 2: +2; 1 revision, 2 closures) |
| Redaction | 6 categories (Appendix A) |
| Classification | **CONFIDENTIAL** |

---

**End of report — CONFIDENTIAL**
