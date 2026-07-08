# apk-root-detection

Scans an Android APK for root and integrity detection before you start dynamic testing. Tells you what's blocking you and how to bypass it.

Works on obfuscated apps — R8 renames classes and methods but can't rename string constants like `/system/bin/su` or `com.topjohnwu.magisk` since those are runtime values.

## Usage

```bash
python3 apk-root-detection.py target.apk
python3 apk-root-detection.py target.apk --verbose
python3 apk-root-detection.py target.apk --json
```

## Requirements

Python 3.10+, no external dependencies.

## Related

- [apk-secret-scanner](https://github.com/Karoliukas29/apk-secret-scanner) — find hardcoded API keys and secrets
- [quick-apk-analysis](https://github.com/Karoliukas29/quick_apk_analysis) — full static audit with MobSF and manifest analysis
