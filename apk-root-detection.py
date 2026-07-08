#!/usr/bin/env python3
"""
apk-root-detection.py — Find root and integrity detection mechanisms in an Android APK.

Works on obfuscated apps — searches string constants (file paths, package names,
API class names) that survive R8/ProGuard/DexGuard name mangling because they
are runtime values, not identifiers.

Detects:
  Libraries    : RootBeer, rootjava, libsu (topjohnwu)
  APIs         : SafetyNet Attestation, Play Integrity API, Knox (Samsung)
  File checks  : su binary paths, Magisk paths, KernelSU/APatch paths, BusyBox
  Package checks: Magisk, SuperSU, KingRoot, KingoRoot, Lucky Patcher, etc.
  Build checks : test-keys, ro.debuggable, ro.secure, userdebug build type
  Hook detection: Xposed, LSPosed, Frida

Usage:
  apk-root-detection.py target.apk
  apk-root-detection.py target.apk --verbose
  apk-root-detection.py target.apk --json
"""

import argparse
import json
import re
import struct
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path


CONFIDENCE_RANK = {"CONFIRMED": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
CONFIDENCE_ICON = {"CONFIRMED": "✅", "HIGH": "🟢", "MEDIUM": "🟡", "LOW": "🟠"}


@dataclass
class RootCheck:
    mechanism: str
    category: str       # library | api | filesystem | package | build | hook
    confidence: str     # CONFIRMED | HIGH | MEDIUM | LOW
    description: str
    indicators: list = field(default_factory=list)
    bypass: list = field(default_factory=list)


# ── DEX string extraction ─────────────────────────────────────────────────────

def _read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    result, shift, consumed = 0, 0, 0
    while offset + consumed < len(data):
        b = data[offset + consumed]
        consumed += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, consumed


def _parse_dex_strings(dex_bytes: bytes) -> list[str]:
    try:
        if dex_bytes[:4] != b'dex\n' or len(dex_bytes) < 0x40:
            return []
        n   = struct.unpack_from('<I', dex_bytes, 0x38)[0]
        off = struct.unpack_from('<I', dex_bytes, 0x3C)[0]
        out = []
        for i in range(min(n, 300_000)):
            ptr = off + i * 4
            if ptr + 4 > len(dex_bytes):
                break
            do = struct.unpack_from('<I', dex_bytes, ptr)[0]
            if do >= len(dex_bytes):
                continue
            _, h = _read_uleb128(dex_bytes, do)
            s = do + h
            null = dex_bytes.find(b'\x00', s)
            if null == -1 or null - s > 32768:
                continue
            try:
                out.append(dex_bytes[s:null].decode('utf-8', errors='replace'))
            except Exception:
                pass
        return out
    except Exception:
        return re.findall(r'[ -~]{6,}', dex_bytes.decode('latin-1', errors='replace'))


def _native_strings(so_bytes: bytes) -> list[str]:
    return re.findall(r'[ -~]{6,}', so_bytes.decode('latin-1', errors='replace'))


# ── Detection databases ───────────────────────────────────────────────────────

# ── 1. Known root-detection libraries ────────────────────────────────────────
LIBRARY_SIGS = [
    {
        "mechanism": "RootBeer Library",
        "category": "library",
        "description": (
            "RootBeer (github.com/scottyab/rootbeer) is the most common open-source "
            "root detection library. It runs ~10 checks: su paths, test-keys, dangerous "
            "props, Busybox, root package list, and native checks. "
            "Obfuscation renames the class but the string constants remain."
        ),
        "patterns": [
            r"com[./]scottyab[./]rootbeer",
            r"RootBeer",
            r"detectRootManagementApps",
            r"detectPotentiallyDangerousApps",
            r"detectTestKeys",
            r"checkForBusyBoxBinary",
            r"checkForSuBinary",
            r"checkSuExists",
            r"checkForRWPaths",
            r"checkDangerousProps",
            r"checkForRootNative",
        ],
        "bypass": [
            "Find the obfuscated isRooted() method with Frida and hook it to return false:",
            "  Java.use('com.scottyab.rootbeer.RootBeer').isRooted.implementation = function() { return false; }",
            "If class is renamed by R8, search by string: grep for 'detectTestKeys' in jadx output to find the class.",
            "Alternatively use Magisk DenyList + Shamiko module to hide root from the process.",
        ],
        "confirmed_patterns": [r"com[./]scottyab[./]rootbeer", r"RootBeer"],
    },
    {
        "mechanism": "libsu / topjohnwu",
        "category": "library",
        "description": (
            "libsu (github.com/topjohnwu/libsu) provides a high-level API for running "
            "shell commands as root. Its presence means the app integrates su execution, "
            "not just detection — but it may also be used for detection via Shell.su()."
        ),
        "patterns": [
            r"com[./]topjohnwu[./]superuser",
            r"com[./]topjohnwu[./]libsu",
            r"topjohnwu",
        ],
        "bypass": [
            "Hook Shell.su() or ShellUtils.fastCmd() to intercept root shell calls.",
        ],
        "confirmed_patterns": [r"com[./]topjohnwu[./]libsu"],
    },
    {
        "mechanism": "rootjava / libsuperuser (Chainfire)",
        "category": "library",
        "description": (
            "Chainfire's libsuperuser — older root shell library. Less common in new apps "
            "but still found in apps targeting older Android versions."
        ),
        "patterns": [
            r"eu[./]chainfire[./]supersu",
            r"eu[./]chainfire[./]libsuperuser",
            r"eu[./]chainfire",
        ],
        "bypass": [
            "Hook eu.chainfire.libsuperuser.Shell.SU.run() to return empty result.",
        ],
        "confirmed_patterns": [r"eu[./]chainfire[./]libsuperuser"],
    },
]

# ── 2. SafetyNet Attestation ──────────────────────────────────────────────────
SAFETYNET_PATTERNS = [
    r"SafetyNetApi",
    r"SafetyNetClient",
    r"com[./]google[./]android[./]gms[./]safetynet",
    r"SafetyNet\.getClient",
    r"attest\(",
    r"JwsResult",
    r"ctsProfileMatch",
    r"basicIntegrity",
    r"SafetyNetHelper",
]

# ── 3. Play Integrity API ─────────────────────────────────────────────────────
PLAY_INTEGRITY_PATTERNS = [
    r"com[./]google[./]android[./]play[./]core[./]integrity",
    r"IntegrityManager",
    r"IntegrityTokenRequest",
    r"StandardIntegrityManager",
    r"StandardIntegrityToken",
    r"requestIntegrityToken",
    r"MEETS_DEVICE_INTEGRITY",
    r"MEETS_BASIC_INTEGRITY",
    r"MEETS_STRONG_INTEGRITY",
    r"MEETS_VIRTUAL_INTEGRITY",
    r"deviceIntegrity",
    r"appIntegrity",
    r"accountDetails",
]

# ── 4. Knox (Samsung enterprise) ─────────────────────────────────────────────
KNOX_PATTERNS = [
    r"com[./]samsung[./]android[./]knox",
    r"EnterpriseDeviceManager",
    r"KnoxEnterprise",
    r"isContainerKnoxActivated",
    r"isActivePasswordSufficient",
]

# ── 5. Magisk-specific strings ────────────────────────────────────────────────
MAGISK_STRINGS = [
    "/data/adb/magisk",
    "/data/adb/magisk.db",
    "/.magisk",
    "/sbin/.magisk",
    "magisk",
    "MagiskHide",
    "MagiskManager",
    "com.topjohnwu.magisk",
    "io.github.huskydg.magisk",       # Delta/Kitsune Magisk
    "com.fox2code.mmm",                # Fox's Module Manager
    "/data/adb/ksu",                   # KernelSU
    "/data/adb/apd",                   # APatch
    "kernelsu",
    "KernelSU",
    "APatch",
]

# ── 6. su binary paths ────────────────────────────────────────────────────────
SU_PATHS = [
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/su/bin/su",
    "/su/xbin/su",
    "/data/local/su",
    "/data/local/bin/su",
    "/data/local/xbin/su",
    "/system/sd/xbin/su",
    "/system/bin/failsafe/su",
    "/data/adb/su",
    "/magisk/.core/bin/su",
    "/system/app/Superuser.apk",
]

# ── 7. Root management app packages ──────────────────────────────────────────
ROOT_PACKAGES = [
    "com.noshufou.android.su",
    "com.noshufou.android.su.elite",
    "eu.chainfire.supersu",
    "com.koushikdutta.superuser",
    "com.thirdparty.superuser",
    "com.yellowes.su",
    "me.phh.superuser",
    "com.kingroot.kinguser",
    "com.kingo.android.root",
    "com.smedialink.oneclickroot",
    "com.zhiqupk.root.global",
    "com.alephzain.framaroot",
    "com.dimonvideo.luckypatcher",
    "com.chelpus.lackypatch",
    "com.ramdroid.appquarantine",
    "com.ramdroid.appquarantine.pro",
    "com.devadvance.rootcloak",
    "com.devadvance.rootcloakplus",
    "com.saurik.substrate",            # Cydia Substrate
    "de.robv.android.xposed.installer",
]

# ── 8. BusyBox ────────────────────────────────────────────────────────────────
BUSYBOX_STRINGS = [
    "busybox",
    "/system/xbin/busybox",
    "/system/bin/busybox",
    "/data/local/busybox",
    "BusyBox",
]

# ── 9. Build property checks ──────────────────────────────────────────────────
BUILD_STRINGS = [
    "test-keys",
    "ro.debuggable",
    "ro.secure",
    "ro.build.tags",
    "ro.build.type",
    "userdebug",
    "ro.build.selinux",
    r"Build\.TAGS",
    r"Build\.TYPE",
    r"\bgetprop\b",
]

# ── 10. Hook framework detection ──────────────────────────────────────────────
HOOK_STRINGS = [
    "de.robv.android.xposed",
    "XposedBridge",
    "XposedHelpers",
    "XC_MethodHook",
    "org.lsposed",
    "LSPosed",
    "/proc/self/maps",
    "frida-agent",
    "gum-js-loop",
    r"\bfrida\b",
    "re.frida.server",
    "/proc/self/status",
    r"\bTracerPid\b",
]

# ── Compile all patterns ──────────────────────────────────────────────────────

def _compile_list(patterns: list[str]) -> list[re.Pattern]:
    return [re.compile(p, re.IGNORECASE) for p in patterns]

def _compile_exact(strings: list[str]) -> list[re.Pattern]:
    return [re.compile(re.escape(s), re.IGNORECASE) for s in strings]

COMPILED_SAFETYNET     = _compile_list(SAFETYNET_PATTERNS)
COMPILED_PLAY_INTEGRITY= _compile_list(PLAY_INTEGRITY_PATTERNS)
COMPILED_KNOX          = _compile_list(KNOX_PATTERNS)
COMPILED_MAGISK        = _compile_exact(MAGISK_STRINGS)
COMPILED_SU            = _compile_exact(SU_PATHS)
COMPILED_ROOT_PKGS     = _compile_exact(ROOT_PACKAGES)
COMPILED_BUSYBOX       = _compile_exact(BUSYBOX_STRINGS)
COMPILED_BUILD         = _compile_list(BUILD_STRINGS)
COMPILED_HOOKS         = _compile_list(HOOK_STRINGS)


# ── Detectors ─────────────────────────────────────────────────────────────────

def _match_any(strings: list[str], patterns: list[re.Pattern], limit=5) -> list[str]:
    """Return up to `limit` (pattern, matched_string) pairs found in strings list."""
    hits = []
    seen_patterns = set()
    for s in strings:
        for pat in patterns:
            key = pat.pattern
            if key in seen_patterns:
                continue
            if pat.search(s):
                hits.append(f"'{s[:80]}'")
                seen_patterns.add(key)
                if len(hits) >= limit:
                    return hits
    return hits


def detect_libraries(strings: list[str]) -> list[RootCheck]:
    checks = []
    for lib in LIBRARY_SIGS:
        compiled = _compile_list(lib["patterns"])
        confirmed = _compile_list(lib["confirmed_patterns"])
        hits = _match_any(strings, compiled, limit=6)
        if not hits:
            continue
        confirmed_hits = _match_any(strings, confirmed, limit=2)
        confidence = "CONFIRMED" if confirmed_hits else "HIGH"
        checks.append(RootCheck(
            mechanism=lib["mechanism"],
            category=lib["category"],
            confidence=confidence,
            description=lib["description"],
            indicators=hits,
            bypass=lib["bypass"],
        ))
    return checks


def detect_safetynet(strings: list[str]) -> RootCheck | None:
    hits = _match_any(strings, COMPILED_SAFETYNET, limit=6)
    if not hits:
        return None
    confirmed = any(re.search(r"SafetyNetApi|com[./]google[./]android[./]gms[./]safetynet",
                              h, re.IGNORECASE) for h in hits)
    return RootCheck(
        mechanism="SafetyNet Attestation (deprecated)",
        category="api",
        confidence="CONFIRMED" if confirmed else "HIGH",
        description=(
            "Google SafetyNet Attestation API. The app sends a device attestation "
            "request to Google and verifies the signed JWS response. "
            "SafetyNet was deprecated in 2023 — apps using it should migrate to "
            "Play Integrity API, but many haven't yet."
        ),
        indicators=hits,
        bypass=[
            "Magisk + Universal SafetyNet Fix module (passes basicIntegrity on most devices).",
            "Frida: hook SafetyNetApi.attest() to intercept before sending, or hook "
            "JwsResult parsing to inject a valid-looking response.",
            "If the app validates ctsProfileMatch=true, a certified device or spoofed "
            "hardware attestation (via LSPosed + MagiskHide) is required.",
            "Tool: https://github.com/kdrag0n/safetynet-fix",
        ],
    )


def detect_play_integrity(strings: list[str]) -> RootCheck | None:
    hits = _match_any(strings, COMPILED_PLAY_INTEGRITY, limit=6)
    if not hits:
        return None
    confirmed = any(re.search(
        r"com[./]google[./]android[./]play[./]core[./]integrity|IntegrityManager|MEETS_DEVICE_INTEGRITY",
        h, re.IGNORECASE) for h in hits)
    return RootCheck(
        mechanism="Play Integrity API",
        category="api",
        confidence="CONFIRMED" if confirmed else "HIGH",
        description=(
            "Google Play Integrity API — SafetyNet's replacement. Returns three verdicts: "
            "MEETS_BASIC_INTEGRITY (software check), MEETS_DEVICE_INTEGRITY (hardware-backed), "
            "MEETS_STRONG_INTEGRITY (full hardware attestation). "
            "MEETS_DEVICE_INTEGRITY requires a certified, unmodified device — hardest to bypass."
        ),
        indicators=hits,
        bypass=[
            "MEETS_BASIC_INTEGRITY: Magisk DenyList + Shamiko module hides root from the process.",
            "MEETS_DEVICE_INTEGRITY: requires Play Integrity Fix (PIF) Magisk module + "
            "spoofed device fingerprint of a certified device.",
            "Frida: hook StandardIntegrityManager.requestIntegrityToken() and return a "
            "pre-obtained token from a clean device (token is nonce-bound — only works once).",
            "MEETS_STRONG_INTEGRITY: essentially unbypassable without a certified physical device.",
            "Tool: https://github.com/chiteroman/PlayIntegrityFix",
        ],
    )


def detect_knox(strings: list[str]) -> RootCheck | None:
    hits = _match_any(strings, COMPILED_KNOX, limit=4)
    if not hits:
        return None
    return RootCheck(
        mechanism="Samsung Knox Attestation",
        category="api",
        confidence="HIGH",
        description=(
            "App queries the Samsung Knox enterprise API to verify device integrity. "
            "Knox uses a hardware-backed security chip (E-FUSE) that permanently records "
            "if the bootloader was ever unlocked — this cannot be reset."
        ),
        indicators=hits,
        bypass=[
            "Knox warranty bit (E-FUSE) is permanently blown on bootloader unlock — no software bypass.",
            "Use a factory-reset, never-unlocked Samsung device for testing Knox-protected apps.",
            "Frida: hook EnterpriseDeviceManager methods to return spoofed safe values — "
            "works if the app does not additionally verify with a remote Knox attestation server.",
        ],
    )


def detect_magisk(strings: list[str]) -> RootCheck | None:
    hits = _match_any(strings, COMPILED_MAGISK, limit=6)
    if not hits:
        return None
    return RootCheck(
        mechanism="Magisk / KernelSU / APatch Detection",
        category="filesystem",
        confidence="CONFIRMED",
        description=(
            "App explicitly checks for Magisk, KernelSU, or APatch by looking for "
            "their specific paths, package names, or string markers. "
            "These checks survive obfuscation because path strings cannot be renamed."
        ),
        indicators=hits,
        bypass=[
            "Enable Magisk DenyList (or Zygisk DenyList) for the target app's package.",
            "Install Shamiko module for stronger hiding of the Magisk process namespace.",
            "Rename the Magisk app package (built-in feature in Magisk app settings).",
            "Frida: hook java.io.File.exists() and return false for /data/adb/magisk paths:",
            "  Interceptor.attach(ptr, { onLeave(r) { if(path.includes('magisk')) r.replace(0); } })",
        ],
    )


def detect_su_paths(strings: list[str]) -> RootCheck | None:
    hits = _match_any(strings, COMPILED_SU, limit=8)
    if not hits:
        return None
    return RootCheck(
        mechanism="su Binary Path Checks",
        category="filesystem",
        confidence="CONFIRMED",
        description=(
            "App checks for the presence of su binaries at well-known filesystem paths "
            "using File.exists() or Runtime.exec(). This is the most basic root check "
            "and survives all code obfuscation because the path strings are literals."
        ),
        indicators=hits,
        bypass=[
            "Frida: hook java.io.File.exists() to return false for su-related paths:",
            "  var orig = File.exists; File.exists.implementation = function() {",
            "    if(this.getPath().includes('/su')) return false; return orig.call(this); }",
            "Magisk DenyList hides su from the app's mount namespace automatically.",
            "Objection: objection explore  (auto-patches common file existence checks).",
        ],
    )


def detect_root_packages(strings: list[str]) -> RootCheck | None:
    hits = _match_any(strings, COMPILED_ROOT_PKGS, limit=8)
    if not hits:
        return None
    return RootCheck(
        mechanism="Root Management App Package Checks",
        category="package",
        confidence="CONFIRMED",
        description=(
            "App queries PackageManager for known root-management app package names "
            "(SuperSU, Magisk Manager, KingRoot, Lucky Patcher, etc.). "
            "Package name strings survive all obfuscation."
        ),
        indicators=hits,
        bypass=[
            "Frida: hook PackageManager.getPackageInfo() to throw NameNotFoundException "
            "for the listed packages:",
            "  Java.use('android.app.ApplicationPackageManager').getPackageInfo",
            "  .overload('java.lang.String','int').implementation = function(pkg, flags) {",
            "    var blocked = ['com.topjohnwu.magisk','eu.chainfire.supersu',...];",
            "    if(blocked.includes(pkg)) throw NameNotFoundException; return this.getPackageInfo(pkg,flags); }",
            "Magisk DenyList also hides installed Magisk from app's package query.",
        ],
    )


def detect_busybox(strings: list[str]) -> RootCheck | None:
    hits = _match_any(strings, COMPILED_BUSYBOX, limit=4)
    if not hits:
        return None
    return RootCheck(
        mechanism="BusyBox Detection",
        category="filesystem",
        confidence="HIGH",
        description=(
            "App checks for BusyBox — a Unix toolkit commonly installed on rooted devices. "
            "Typically checked via File.exists() on known paths or by running 'which busybox'."
        ),
        indicators=hits,
        bypass=[
            "Simply remove or rename the BusyBox binary on your test device.",
            "Frida: hook File.exists() to return false for busybox paths (same hook as su).",
            "Magisk DenyList hides BusyBox from the app's view if it's installed as a module.",
        ],
    )


def detect_build_props(strings: list[str]) -> RootCheck | None:
    hits = _match_any(strings, COMPILED_BUILD, limit=6)
    if not hits:
        return None
    return RootCheck(
        mechanism="Build Property / Test-Keys Check",
        category="build",
        confidence="HIGH",
        description=(
            "App reads Android build properties (ro.debuggable, ro.secure, ro.build.tags) "
            "to detect modified/engineering builds. A 'test-keys' tag in Build.TAGS "
            "indicates a custom ROM. Unlocked bootloaders often produce 'userdebug' builds."
        ),
        indicators=hits,
        bypass=[
            "Frida: hook android.os.Build fields to return stock values:",
            "  Java.use('android.os.Build').TAGS.value = 'release-keys';",
            "  Java.use('android.os.Build').TYPE.value = 'user';",
            "Magisk module 'MagiskHide Props Config' spoofs build.prop system-wide.",
            "Use a stock, unmodified device if the app uses native getprop (harder to hook).",
        ],
    )


def detect_hook_frameworks(strings: list[str]) -> RootCheck | None:
    hits = _match_any(strings, COMPILED_HOOKS, limit=6)
    if not hits:
        return None

    has_xposed = any("xposed" in h.lower() or "lsposed" in h.lower() for h in hits)
    has_frida   = any("frida" in h.lower() or "gum-js" in h.lower() for h in hits)
    has_proc    = any("/proc/" in h for h in hits)

    parts = []
    if has_xposed: parts.append("Xposed/LSPosed")
    if has_frida:  parts.append("Frida")
    if has_proc:   parts.append("/proc inspection")
    label = " + ".join(parts) if parts else "Hook Framework"

    return RootCheck(
        mechanism=f"Hook Framework Detection ({label})",
        category="hook",
        confidence="HIGH",
        description=(
            "App actively looks for hook frameworks (Xposed, LSPosed, Frida) by scanning "
            "loaded libraries in /proc/self/maps, checking for known thread names "
            "('gum-js-loop', 'frida-agent'), or inspecting the call stack for Xposed frames."
        ),
        indicators=hits,
        bypass=[
            "For Frida detection: rename the Frida server binary and use gadget injection "
            "instead of the standalone server.",
            "Use Frida's --runtime=v8 flag and rename thread names to avoid 'gum-js-loop' detection.",
            "LSPosed with 'Hide from app list' enabled hides most Xposed artifacts.",
            "For /proc/self/maps inspection: hook open()/fopen() native calls and filter "
            "frida-related library paths from the output.",
        ],
    )


# ── Native library scanning ───────────────────────────────────────────────────

def detect_native_root_checks(native_contents: dict[str, bytes]) -> RootCheck | None:
    """Scan .so binaries for root-check strings not present in DEX."""
    all_hits = []
    native_patterns = _compile_list([
        r"/system/bin/su", r"/sbin/su", r"test-keys", r"ro\.debuggable",
        r"magisk", r"busybox", r"XposedBridge", r"frida",
        r"isRooted", r"checkRoot", r"detectRoot",
    ])

    for filename, content in native_contents.items():
        strings = _native_strings(content)
        for s in strings:
            for pat in native_patterns:
                if pat.search(s) and len(s) < 120:
                    hit = f"[{Path(filename).name}] '{s.strip()[:80]}'"
                    if hit not in all_hits:
                        all_hits.append(hit)
                    if len(all_hits) >= 8:
                        break

    if not all_hits:
        return None

    return RootCheck(
        mechanism="Native Root Detection",
        category="filesystem",
        confidence="HIGH",
        description=(
            "Root detection logic found in native (.so) libraries. Native checks are "
            "harder to bypass than Java ones — they run outside the Dalvik/ART VM and "
            "cannot be hooked with standard Java Frida hooks."
        ),
        indicators=all_hits,
        bypass=[
            "Use Frida Interceptor to hook native functions (not Java.use):",
            "  Interceptor.attach(Module.findExportByName('libfoo.so', 'checkRoot'), { onLeave(r) { r.replace(0); } })",
            "If symbols are stripped, find the function by scanning for root-check string references "
            "in the binary with Ghidra or r2 and hook by absolute address.",
            "Repack the APK with the native library patched (NOP the check or replace the return value).",
        ],
    )


# ── Overall bypass difficulty ─────────────────────────────────────────────────

def bypass_difficulty(checks: list[RootCheck]) -> tuple[str, str]:
    mechs = {c.mechanism for c in checks}
    cats  = {c.category for c in checks}

    if any("Play Integrity" in m for m in mechs) and any("Strong" in m or "STRONG" in m for m in mechs):
        return ("VERY HIGH", "Play Integrity MEETS_STRONG_INTEGRITY requires genuine certified hardware.")
    if any("Play Integrity" in m for m in mechs):
        return ("HIGH", "Play Integrity MEETS_DEVICE_INTEGRITY needs Play Integrity Fix module + fingerprint spoofing.")
    if any("Knox" in m for m in mechs):
        return ("HIGH", "Knox E-FUSE warranty bit cannot be reset in software.")
    if any("SafetyNet" in m for m in mechs) and "native" in cats:
        return ("HIGH", "SafetyNet + native checks: need Magisk fix module and native hook.")
    if any("SafetyNet" in m for m in mechs):
        return ("MEDIUM-HIGH", "SafetyNet: Magisk + Universal SafetyNet Fix usually sufficient.")
    if "native" in cats:
        return ("MEDIUM-HIGH", "Native root checks require Frida native interceptors or binary patching.")
    if len(checks) >= 4:
        return ("MEDIUM", "Multiple Java-level checks: Objection + Magisk DenyList covers most.")
    if checks:
        return ("LOW-MEDIUM", "Basic root checks: Objection auto-bypass or Magisk DenyList.")
    return ("NONE", "No root detection found.")


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(
        description="Find root and integrity detection mechanisms in an Android APK."
    )
    ap.add_argument('apk', type=Path)
    ap.add_argument('--verbose', '-v', action='store_true', help="Show all indicators")
    ap.add_argument('--json', action='store_true', help="Output JSON")
    args = ap.parse_args()

    if not args.apk.exists():
        print(f"[!] File not found: {args.apk}", file=sys.stderr)
        sys.exit(1)

    # ── Parse APK ────────────────────────────────────────────────────────────
    all_strings: list[str] = []
    native_contents: dict[str, bytes] = {}
    dex_count = 0

    try:
        with zipfile.ZipFile(args.apk, 'r') as zf:
            for info in zf.infolist():
                name = info.filename
                if re.match(r'classes\d*\.dex$', name):
                    try:
                        all_strings.extend(_parse_dex_strings(zf.read(name)))
                        dex_count += 1
                    except Exception:
                        pass
                elif name.endswith('.so') and info.file_size <= 12 * 1024 * 1024:
                    try:
                        native_contents[name] = zf.read(name)
                    except Exception:
                        pass
    except zipfile.BadZipFile:
        print(f"[!] Not a valid ZIP/APK: {args.apk}", file=sys.stderr)
        sys.exit(1)

    # ── Run detectors ─────────────────────────────────────────────────────────
    checks: list[RootCheck] = []
    checks.extend(detect_libraries(all_strings))

    for fn in (detect_safetynet, detect_play_integrity, detect_knox,
               detect_magisk, detect_su_paths, detect_root_packages,
               detect_busybox, detect_build_props, detect_hook_frameworks):
        result = fn(all_strings)
        if result:
            checks.append(result)

    native = detect_native_root_checks(native_contents)
    if native:
        checks.append(native)

    checks.sort(key=lambda c: CONFIDENCE_RANK.get(c.confidence, 0), reverse=True)
    diff, diff_reason = bypass_difficulty(checks)

    # ── JSON ──────────────────────────────────────────────────────────────────
    if args.json:
        print(json.dumps({
            "apk": args.apk.name,
            "bypass_difficulty": diff,
            "difficulty_reason": diff_reason,
            "dex_files_scanned": dex_count,
            "native_libs_scanned": len(native_contents),
            "checks_found": len(checks),
            "detections": [
                {
                    "mechanism": c.mechanism, "category": c.category,
                    "confidence": c.confidence, "description": c.description,
                    "indicators": c.indicators, "bypass": c.bypass,
                }
                for c in checks
            ],
        }, indent=2))
        return

    # ── Text output ───────────────────────────────────────────────────────────
    W = 64
    print(f"\n{'='*W}")
    print(f"  Root & Integrity Detection Analysis")
    print(f"  Target : {args.apk.name}")
    print(f"  Scanned: {dex_count} DEX file(s), {len(native_contents)} native lib(s)")
    print(f"{'='*W}\n")

    print(f"  Bypass difficulty : {diff}")
    print(f"  {diff_reason}\n")

    if not checks:
        print("  No root or integrity detection found.\n")
    else:
        print(f"  Mechanisms found ({len(checks)}):\n")
        for c in checks:
            icon = CONFIDENCE_ICON.get(c.confidence, "❓")
            print(f"  {icon} [{c.confidence}] {c.mechanism}  [{c.category}]")
            print(f"     {c.description}")

            show_ind = c.indicators if args.verbose else c.indicators[:3]
            if show_ind:
                print(f"     Indicators:")
                for ind in show_ind:
                    print(f"       • {ind}")
                if not args.verbose and len(c.indicators) > 3:
                    print(f"       … +{len(c.indicators)-3} more (--verbose)")

            if c.bypass:
                print(f"     Bypass:")
                for b in c.bypass:
                    print(f"       → {b}")
            print()

    print(f"{'='*W}\n")


if __name__ == "__main__":
    main()
