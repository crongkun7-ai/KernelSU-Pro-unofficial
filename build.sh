#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
source "$HOME/workspace/android-toolchain/ksu-env.sh"
# signing.properties: KEYSTORE_FILE/KEYSTORE_PASSWORD/KEY_ALIAS/KEY_PASSWORD (never commit)
set -a; source ./signing.properties; set +a
mkdir -p manager/app/src/main/jniLibs/arm64-v8a ../dist
if [ ! -f manager/app/src/main/jniLibs/arm64-v8a/libksud.so ]; then
  cp "$HOME/workspace/android-toolchain/ksud-verify-target/aarch64-linux-android/release/ksud" manager/app/src/main/jniLibs/arm64-v8a/libksud.so
fi
cd manager
./gradlew --no-daemon -Dorg.gradle.internal.http.socketTimeout=180000 -Dorg.gradle.internal.http.connectionTimeout=60000 -Dorg.gradle.jvmargs=-Xmx1024m --max-workers=1 \
  -PKSU_NAME="KernelSU Pro" \
  -PKSU_PACKAGE_NAME="io.github.crongkun7.kernelsupro" \
  -PKEYSTORE_FILE="$KEYSTORE_FILE" -PKEYSTORE_PASSWORD="$KEYSTORE_PASSWORD" \
  -PKEY_ALIAS="$KEY_ALIAS" -PKEY_PASSWORD="$KEY_PASSWORD" \
  testDebugUnitTest assembleRelease
APK=$(ls -t app/build/outputs/apk/release/*.apk | head -1)
cp "$APK" ../../dist/KernelSU_Pro_3.3.2-pro4.apk
cd ../../dist && sha256sum KernelSU_Pro_3.3.2-pro4.apk | tee KernelSU_Pro_3.3.2-pro4.apk.sha256
"$ANDROID_HOME/build-tools/37.0.0/apksigner" verify --print-certs KernelSU_Pro_3.3.2-pro4.apk || true
"$ANDROID_HOME/build-tools/37.0.0/aapt2" dump badging KernelSU_Pro_3.3.2-pro4.apk | head -n 5 || true
unzip -l KernelSU_Pro_3.3.2-pro4.apk | grep -E "libksud|classes.*dex" || true
