"""Build the arm64 LAN client with the Android SDK, NDK, JDK and Rust."""
import argparse
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "android"
OUT = ROOT / "target" / "android"
WIN = os.name == "nt"
ABI = "aarch64-linux-android"


def run(args, **kwargs):
    subprocess.run([str(a) for a in args], cwd=ROOT, check=True, **kwargs)


def android_tool(folder, name, windows="exe"):
    return folder / (f"{name}.{windows}" if WIN else name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sdk", default=os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT"))
    parser.add_argument("--ndk", default=os.getenv("ANDROID_NDK_HOME"))
    parser.add_argument("--test-apk", action="store_true", help="Also build the device interoperability test")
    parser.add_argument("--parallel-install", action="store_true", help="Build a separately installed LAN test app without interrupting the normal app")
    parser.add_argument("--debug", action="store_true", help="Also build a debuggable APK for the adb debug channel (Nyarl-Room-arm64-debug.apk)")
    args = parser.parse_args()
    if not args.sdk:
        parser.error("set ANDROID_HOME or pass --sdk")
    sdk = Path(args.sdk).resolve()
    ndk = Path(args.ndk).resolve() if args.ndk else sdk / "ndk" / "28.2.13676358"
    host = "windows-x86_64" if WIN else ("darwin-x86_64" if platform.system() == "Darwin" else "linux-x86_64")
    llvm = ndk / "toolchains/llvm/prebuilt" / host / "bin"
    tools = sdk / "build-tools/35.0.0"
    android = sdk / "platforms/android-35/android.jar"
    OUT.mkdir(parents=True, exist_ok=True)
    native_tmp = OUT / "native-tmp"
    native_tmp.mkdir(exist_ok=True)
    env = dict(os.environ)
    env.update({k: str(native_tmp) for k in ("TMP", "TEMP", "TMPDIR")})
    env.update({
        "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER": str(android_tool(llvm, ABI+"28-clang", "cmd")),
        "CC_aarch64_linux_android": str(android_tool(llvm, "clang")),
        "CFLAGS_aarch64_linux_android": "--target=aarch64-linux-android28",
        "AR_aarch64_linux_android": str(android_tool(llvm, "llvm-ar")),
        "CARGO_PROFILE_RELEASE_LTO": "false",
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16",
    })
    run(["cargo", "build", "--locked", "--release", "--lib", "--target", ABI], env=env)
    OUT.mkdir(parents=True, exist_ok=True)
    store = Path.home() / ".android/debug.keystore"
    if not store.exists():
        store.parent.mkdir(parents=True, exist_ok=True)
        run(["keytool", "-genkeypair", "-keystore", store, "-storepass", "android", "-keypass", "android",
             "-alias", "androiddebugkey", "-keyalg", "RSA", "-keysize", "3072", "-validity", "10000",
             "-dname", "CN=Android Debug,O=Android,C=US"])
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        stage = Path(tmp)
        def package(label, manifest, src, app=False, classpath=None):
            unit = stage / label
            classes = unit / "classes"
            classes.mkdir(parents=True)
            sources = sorted(src.rglob("*.java"))
            run(["javac", "-encoding", "UTF-8", "-source", "8", "-target", "8", "-Xlint:-options",
                 "-bootclasspath", os.pathsep.join((str(android),str(tools / "core-lambda-stubs.jar"))), "-classpath", classpath or android, "-d", classes, *sources])
            jar = unit / "code.jar"
            run(["jar", "cf", jar, "-C", classes, "."])
            dex = unit / "dex"
            dex.mkdir()
            d8 = android_tool(tools, "d8", "bat")
            run([d8, "--min-api", "28", "--lib", android, *(["--classpath", classpath] if classpath else []),
                 "--output", dex, jar])
            aapt = android_tool(tools, "aapt2")
            resources = []
            if app:
                res = unit / "res.zip"
                run([aapt, "compile", "--dir", APP / "res", "-o", res])
                resources.append(res)
            raw = unit / "raw.apk"
            run([aapt, "link", "-I", android, "--manifest", manifest, "-o", raw, *resources])
            with zipfile.ZipFile(raw, "a") as apk:
                apk.write(dex / "classes.dex", "classes.dex", zipfile.ZIP_DEFLATED)
                if app:
                    native = ROOT / "target" / ABI / "release/libnyarl.so"
                    apk.write(native, "lib/arm64-v8a/libnyarl.so", zipfile.ZIP_STORED)
            aligned = unit / "aligned.apk"
            run([android_tool(tools, "zipalign"), "-P", "16", "-f", "4", raw, aligned])
            dest = OUT / (label + ".apk")
            signer = android_tool(tools, "apksigner", "bat")
            run([signer, "sign", "--ks", store, "--ks-key-alias", "androiddebugkey", "--ks-pass", "pass:android",
                 "--key-pass", "pass:android", "--out", dest, aligned])
            run([signer, "verify", dest])
            print(dest, flush=True)
            return jar
        manifest, test_manifest = APP/"AndroidManifest.xml", APP/"test/AndroidManifest.xml"
        suffix = ""
        if args.parallel_install:
            suffix = "-LAN"
            manifest = stage/"app-manifest.xml"
            manifest.write_text((APP/"AndroidManifest.xml").read_text(encoding="utf8")
                .replace('package="org.nyarl.room"', 'package="org.nyarl.room.lan"')
                .replace('android:name=".RoomActivity"', 'android:name="org.nyarl.room.RoomActivity"')
                .replace('android:label="群聊"', 'android:label="群聊 · 测试"'),encoding="utf8")
            test_manifest = stage/"test-manifest.xml"
            test_manifest.write_text((APP/"test/AndroidManifest.xml").read_text(encoding="utf8")
                .replace('org.nyarl.room.interop"', 'org.nyarl.room.lan.interop"')
                .replace('android:targetPackage="org.nyarl.room"', 'android:targetPackage="org.nyarl.room.lan"'),encoding="utf8")
        main_jar = package("Nyarl-Room-arm64"+suffix,manifest,APP/"src",app=True)
        if args.debug:
            debug_manifest = stage/"app-manifest-debug.xml"
            debug_manifest.write_text(manifest.read_text(encoding="utf8")
                .replace("<application ","<application android:debuggable=\"true\" ",1),encoding="utf8")
            package("Nyarl-Room-arm64"+suffix+"-debug",debug_manifest,APP/"src",app=True)
        if args.test_apk:
            package("Room-Interop-Test"+suffix,test_manifest,APP/"test/src",classpath=main_jar)


if __name__ == "__main__":
    main()
