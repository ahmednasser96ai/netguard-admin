#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-/opt/android-sdk}"
BUILD_TOOLS="$SDK/build-tools/35.0.0"
PLATFORM_JAR="$SDK/platforms/android-35/android.jar"

OUT_DIR="$PROJECT_DIR/build"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/gen" "$OUT_DIR/obj" "$OUT_DIR/compiled" "$OUT_DIR/dex"

echo "1/6 Compiling Android resources (aapt2)..."
"$BUILD_TOOLS/aapt2" compile --dir "$PROJECT_DIR/res" -o "$OUT_DIR/compiled/res.zip"

echo "2/6 Linking resources & assets (aapt2)..."
"$BUILD_TOOLS/aapt2" link \
  --manifest "$PROJECT_DIR/AndroidManifest.xml" \
  -I "$PLATFORM_JAR" \
  -A "$PROJECT_DIR/assets" \
  -o "$OUT_DIR/unsigned.apk" \
  --java "$OUT_DIR/gen" \
  --auto-add-overlay \
  "$OUT_DIR/compiled/res.zip"

echo "3/6 Compiling Java sources (javac)..."
javac -source 11 -target 11 -encoding UTF-8 \
  -cp "$PLATFORM_JAR" \
  -d "$OUT_DIR/obj" \
  $(find "$OUT_DIR/gen" "$PROJECT_DIR/src" -name "*.java")

echo "4/6 Converting bytecode to DEX (d8)..."
"$BUILD_TOOLS/d8" --lib "$PLATFORM_JAR" --min-api 24 \
  --output "$OUT_DIR/dex" \
  $(find "$OUT_DIR/obj" -name "*.class")

echo "5/6 Packaging classes.dex & aligning APK..."
(cd "$OUT_DIR/dex" && zip -q "$OUT_DIR/unsigned.apk" classes.dex)
"$BUILD_TOOLS/zipalign" -f -p 4 "$OUT_DIR/unsigned.apk" "$OUT_DIR/aligned.apk"

KEYSTORE="$PROJECT_DIR/netguard-release.jks"
KS_PASS="${NETGUARD_KS_PASS:-netguard-local-dev}"
KEY_PASS="${NETGUARD_KEY_PASS:-$KS_PASS}"
if [ ! -f "$KEYSTORE" ]; then
  echo "Generating local signing keystore..."
  keytool -genkeypair -v \
    -keystore "$KEYSTORE" \
    -alias netguard \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass "$KS_PASS" -keypass "$KEY_PASS" \
    -dname "CN=NetGuard Admin, O=HomeLAN, C=EG" >/dev/null 2>&1
fi

FINAL_APK="$PROJECT_DIR/NetGuard-Admin.apk"
echo "6/6 Signing APK (apksigner)..."
"$BUILD_TOOLS/apksigner" sign \
  --ks "$KEYSTORE" \
  --ks-key-alias netguard \
  --ks-pass "pass:$KS_PASS" \
  --key-pass "pass:$KEY_PASS" \
  --out "$FINAL_APK" \
  "$OUT_DIR/aligned.apk"

echo "Verifying APK signature & manifest..."
"$BUILD_TOOLS/apksigner" verify --print-certs "$FINAL_APK"
"$BUILD_TOOLS/aapt2" dump badging "$FINAL_APK" | sed -n '1,18p'
ls -lh "$FINAL_APK"
sha256sum "$FINAL_APK"
