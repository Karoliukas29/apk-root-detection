# apk-root-detection

Static pre-analysis tool that finds root and integrity detection mechanisms in Android APKs before you start dynamic testing.

Answers the question **"what do I need to bypass before I can attach Frida?"** — so you walk into dynamic analysis prepared instead of discovering protections after your session is already broken.

Works on **obfuscated apps**. R8/ProGuard rename class and method names, but string constants (file paths, package names, API class names) survive because they are runtime values passed to `File.exists()`, `PackageManager.getPackageInfo()`, and similar APIs.

---

## What it detects

| Mechanism | Examples | Why it survives obfuscation |
|---|---|---|
| **Root detection libraries** | RootBeer, libsu, libsuperuser | Library package paths are fixed strings |
| **Play Integrity API** | `MEETS_DEVICE_INTEGRITY`, `IntegrityManager` | Google Play library — names are fixed |
| **SafetyNet Attestation** | `SafetyNetApi`, `ctsProfileMatch`, `basicIntegrity` | GMS library strings — fixed |
| **Samsung Knox** | `EnterpriseDeviceManager`, Knox package paths | Samsung API names — fixed |
| **Magisk / KernelSU / APatch** | `/data/adb/magisk`, `com.topjohnwu.magisk` | Filesystem paths are runtime values |
| **su binary checks** | `/system/bin/su`, `/sbin/su`, `/system/xbin/su` | Passed to `File.exists()` at runtime |
| **Root app packages** | SuperSU, KingRoot, LuckyPatcher, KingoRoot | PackageManager queries use literal strings |
| **BusyBox** | `/system/xbin/busybox`, `busybox` binary | Filesystem path strings |
| **Build property checks** | `test-keys`, `ro.debuggable`, `userdebug` | Compared at runtime against literal strings |
| **Hook framework detection** | Xposed, LSPosed, Frida, `gum-js-loop` | Thread and library names are constants |
| **Native root checks** | Root strings inside `.so` libraries | Extracted from native binary string table |

---

## Where it fits in your workflow

```
apk-root-detection.py        →   set up bypasses   →   attach Frida / Objection   →   dynamic analysis
```

Without it you attach Frida, the app crashes, and you spend time guessing what blocked it. With it you know upfront — Play Integrity needs a different bypass than RootBeer, and Knox means you need a physical uncertified Samsung device.

---

## Installation

No dependencies beyond the Python standard library.

```bash
git clone https://github.com/Karoliukas29/apk-root-detection.git
cd apk-root-detection
chmod +x apk-root-detection.py
```

Requires Python 3.10+.

---

## Usage

```bash
# Basic scan — shows mechanisms found + bypass hints
python3 apk-root-detection.py target.apk

# Show all matched indicator strings (not just first 3)
python3 apk-root-detection.py target.apk --verbose

# JSON output for scripting / CI pipelines
python3 apk-root-detection.py target.apk --json
```

---

## Example output

```
================================================================
  Root & Integrity Detection Analysis
  Target : app-debug.apk
  Scanned: 15 DEX file(s), 0 native lib(s)
================================================================

  Bypass difficulty : HIGH
  Play Integrity MEETS_DEVICE_INTEGRITY needs Play Integrity Fix module + fingerprint spoofing.

  Mechanisms found (2):

  ✅ [CONFIRMED] Play Integrity API  [api]
     Google Play Integrity API — SafetyNet's replacement. Returns three verdicts:
     MEETS_BASIC_INTEGRITY (software check), MEETS_DEVICE_INTEGRITY (hardware-backed),
     MEETS_STRONG_INTEGRITY (full hardware attestation).
     Indicators:
       • 'IntegrityTokenRequest{nonce='
       • 'Lcom/google/android/play/core/integrity/IntegrityManager;'
       • 'OnRequestIntegrityTokenCallback'
     Bypass:
       → MEETS_BASIC_INTEGRITY: Magisk DenyList + Shamiko module hides root from the process.
       → MEETS_DEVICE_INTEGRITY: requires Play Integrity Fix (PIF) Magisk module +
         spoofed device fingerprint of a certified device.
       → Tool: https://github.com/chiteroman/PlayIntegrityFix

  🟢 [HIGH] Build Property / Test-Keys Check  [build]
     App reads android.os.Build fields to detect modified/engineering builds.
     Indicators:
       • 'Test-keys aren't accepted on this build.'
       • 'userdebug'
     Bypass:
       → Java.use('android.os.Build').TAGS.value = 'release-keys';
       → Java.use('android.os.Build').TYPE.value = 'user';
       → Magisk module 'MagiskHide Props Config' spoofs build.prop system-wide.

================================================================
```

---

## Bypass difficulty levels

| Level | Meaning |
|---|---|
| `NONE` | No root detection found |
| `LOW-MEDIUM` | Basic checks — Objection auto-bypass usually works |
| `MEDIUM` | Multiple Java checks — Magisk DenyList + Objection |
| `MEDIUM-HIGH` | SafetyNet or native checks — needs specific Magisk modules |
| `HIGH` | Play Integrity MEETS_DEVICE_INTEGRITY — needs PIF module + fingerprint spoof |
| `VERY HIGH` | Play Integrity MEETS_STRONG_INTEGRITY or Knox — requires genuine certified hardware |

---

## How it works

The script opens the APK as a ZIP, parses the string table from every DEX file (`classes.dex` through `classes15.dex`), and extracts printable strings from any native `.so` libraries. It then matches those strings against a database of known signatures — file paths, package names, API class names, and library identifiers.

Because it targets **string constants** rather than class or method names, it works on R8/ProGuard obfuscated apps. String encryption (DexGuard) would hide these strings, but the obfuscation scanner ([apk-obfuscation](https://github.com/Karoliukas29/apk-secret-scanner)) detects that case.

---

## Related tools

- [apk-secret-scanner](https://github.com/Karoliukas29/apk-secret-scanner) — scan APKs for hardcoded API keys and secrets
- [quick-apk-analysis](https://github.com/Karoliukas29/quick_apk_analysis) — full static audit with MobSF, manifest analysis, and secret scanning

---

## License

MIT
