#!/data/data/com.termux/files/usr/bin/bash
set -e
source ~/android-env.sh
cd ~/warp-root
rm -rf classes gen base.apk classes.dex aar
mkdir -p classes gen aar
aapt2 compile --dir res -o res.zip
aapt2 link -o base.apk -R res.zip -A assets -I ~/android-sdk/platforms/android-35/android.jar --manifest AndroidManifest.xml --java gen
javac -encoding UTF-8 -source 17 -target 17 -cp ~/android-sdk/platforms/android-35/android.jar:libs/okhttp-4.12.0.jar:libs/okio-jvm-3.6.0.jar:libs/kotlin-stdlib-1.8.21.jar -d classes $(find src -name '*.java')
d8 --lib ~/android-sdk/platforms/android-35/android.jar --output . $(find classes -name '*.class') libs/okhttp-4.12.0.jar libs/okio-jvm-3.6.0.jar libs/kotlin-stdlib-1.8.21.jar
zip -q base.apk classes.dex
if [ ! -f debug.keystore ]; then
  keytool -genkeypair -keystore debug.keystore -storepass android -keypass android -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi
apksigner sign --ks debug.keystore --ks-pass pass:android --key-pass pass:android --out warproot.apk base.apk
apksigner verify warproot.apk
ls -lh warproot.apk
