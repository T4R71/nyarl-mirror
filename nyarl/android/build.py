"""Build the arm64 LAN client with the Android SDK, NDK, JDK and Rust.

Release APKs are signed with the private key named by NYARL_ANDROID_KEYSTORE,
NYARL_ANDROID_KEYSTORE_PASS and NYARL_ANDROID_KEY_ALIAS, or by the
storeFile/storePassword/keyAlias/keyPassword entries of
I:/nyarl-keys/keystore.properties (the directory can be moved with
NYARL_ANDROID_KEYS_DIR). The debug APK keeps using ~/.android/debug.keystore.
The version comes from nyarl/Cargo.toml and is written into the manifest.
"""
import argparse
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "android"
OUT = ROOT / "target" / "android"
KEYS_DIR = Path(os.getenv("NYARL_ANDROID_KEYS_DIR") or "I:/nyarl-keys")
KEYS_PROPS = KEYS_DIR / "keystore.properties"
WIN = os.name == "nt"
ABI = "aarch64-linux-android"
DEBUG_ALIAS = "androiddebugkey"


def run(args, **kwargs):
    subprocess.run([str(a) for a in args], cwd=ROOT, check=True, **kwargs)


def android_tool(folder, name, windows="exe"):
    return folder / (f"{name}.{windows}" if WIN else name)


def die(message):
    raise SystemExit(f"error: {message}")


def read_properties(path):
    values = {}
    for line in path.read_text(encoding="utf8").splitlines():
        line = line.strip()
        if not line or line[0] in "#!":
            continue
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip()
    return values


def release_signing():
    """Keystore, alias and passwords for release APKs; the debug key is never a fallback."""
    store = os.getenv("NYARL_ANDROID_KEYSTORE")
    if store:
        password = os.getenv("NYARL_ANDROID_KEYSTORE_PASS")
        alias = os.getenv("NYARL_ANDROID_KEY_ALIAS")
        key_password = os.getenv("NYARL_ANDROID_KEY_PASS") or password
        missing = [name for name, value in (("NYARL_ANDROID_KEYSTORE_PASS", password),
                                            ("NYARL_ANDROID_KEY_ALIAS", alias)) if not value]
        if missing:
            die("NYARL_ANDROID_KEYSTORE is set but " + " and ".join(missing) + " is not")
        store = Path(store).expanduser()
    elif KEYS_PROPS.is_file():
        props = read_properties(KEYS_PROPS)
        store, password, alias = props.get("storeFile"), props.get("storePassword"), props.get("keyAlias")
        key_password = props.get("keyPassword") or password
        if not (store and password and alias):
            die(f"{KEYS_PROPS} must define storeFile, storePassword and keyAlias")
        store = Path(store).expanduser()
        if not store.is_absolute():
            store = KEYS_PROPS.parent / store
    else:
        die("release signing is not configured: set NYARL_ANDROID_KEYSTORE, "
            "NYARL_ANDROID_KEYSTORE_PASS and NYARL_ANDROID_KEY_ALIAS, or create "
            f"{KEYS_PROPS} with storeFile/storePassword/keyAlias/keyPassword. "
            "Release builds are never signed with the debug key.")
    if not store.is_file():
        die(f"release keystore not found: {store}")
    return {"store": store, "alias": alias, "store_password": password, "key_password": key_password}


def debug_signing():
    store = Path.home() / ".android/debug.keystore"
    if not store.exists():
        store.parent.mkdir(parents=True, exist_ok=True)
        run(["keytool", "-genkeypair", "-keystore", store, "-storepass", "android", "-keypass", "android",
             "-alias", DEBUG_ALIAS, "-keyalg", "RSA", "-keysize", "3072", "-validity", "10000",
             "-dname", "CN=Android Debug,O=Android,C=US"])
    return {"store": store, "alias": DEBUG_ALIAS, "store_password": "android", "key_password": "android"}


def crate_version():
    in_package = False
    for line in (ROOT / "Cargo.toml").read_text(encoding="utf8").splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_package = stripped == "[package]"
            continue
        match = re.fullmatch(r'version\s*=\s*"([^"]+)"', stripped)
        if in_package and match:
            return match.group(1)
    die("no [package] version in Cargo.toml")


def version_code(version):
    parts = version.split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        die(f"Cargo.toml version {version} is not MAJOR.MINOR.PATCH")
    major, minor, patch = (int(part) for part in parts)
    if minor > 99 or patch > 99:
        die(f"Cargo.toml version {version} has minor/patch above 99, which versionCode cannot hold")
    return major * 10000 + minor * 100 + patch


def versioned_manifest(version, code):
    text = (APP / "AndroidManifest.xml").read_text(encoding="utf8")
    text, codes = re.subn(r'android:versionCode="[^"]*"', f'android:versionCode="{code}"', text, count=1)
    text, names = re.subn(r'android:versionName="[^"]*"', f'android:versionName="{version}"', text, count=1)
    if codes != 1 or names != 1:
        die("AndroidManifest.xml needs android:versionCode and android:versionName")
    return text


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
    release = release_signing()
    version = crate_version()
    code = version_code(version)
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
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        stage = Path(tmp)
        def package(label, manifest, src, keys, app=False, classpath=None):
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
            run([signer, "sign", "--ks", keys["store"], "--ks-key-alias", keys["alias"],
                 "--ks-pass", "env:NYARL_SIGN_STORE_PASS", "--key-pass", "env:NYARL_SIGN_KEY_PASS",
                 "--out", dest, aligned],
                env={**env, "NYARL_SIGN_STORE_PASS": keys["store_password"],
                     "NYARL_SIGN_KEY_PASS": keys["key_password"]})
            run([signer, "verify", "--print-certs", dest])
            print(dest, flush=True)
            return jar
        manifest = stage/"app-manifest.xml"
        manifest.write_text(versioned_manifest(version, code), encoding="utf8")
        test_manifest = APP/"test/AndroidManifest.xml"
        suffix = ""
        if args.parallel_install:
            suffix = "-LAN"
            manifest.write_text(versioned_manifest(version, code)
                .replace('package="org.nyarl.room"', 'package="org.nyarl.room.lan"')
                .replace('android:name=".RoomActivity"', 'android:name="org.nyarl.room.RoomActivity"')
                .replace('android:label="群聊"', 'android:label="群聊 · 测试"'),encoding="utf8")
            test_manifest = stage/"test-manifest.xml"
            test_manifest.write_text((APP/"test/AndroidManifest.xml").read_text(encoding="utf8")
                .replace('org.nyarl.room.interop"', 'org.nyarl.room.lan.interop"')
                .replace('android:targetPackage="org.nyarl.room"', 'android:targetPackage="org.nyarl.room.lan"'),encoding="utf8")
        main_jar = package("Nyarl-Room-arm64"+suffix,manifest,APP/"src",release,app=True)
        if args.debug:
            debug_manifest = stage/"app-manifest-debug.xml"
            debug_manifest.write_text(manifest.read_text(encoding="utf8")
                .replace("<application ","<application android:debuggable=\"true\" ",1),encoding="utf8")
            package("Nyarl-Room-arm64"+suffix+"-debug",debug_manifest,APP/"src",debug_signing(),app=True)
        if args.test_apk:
            package("Room-Interop-Test"+suffix,test_manifest,APP/"test/src",release,classpath=main_jar)


if __name__ == "__main__":
    main()
