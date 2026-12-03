"""Build the LAN client for one or more ABIs with the Android SDK, NDK, JDK and Rust.

Release APKs are signed with the private key named by NYARL_ANDROID_KEYSTORE,
NYARL_ANDROID_KEYSTORE_PASS and NYARL_ANDROID_KEY_ALIAS, or by the
storeFile/storePassword/keyAlias/keyPassword entries of
I:/nyarl-keys/keystore.properties (the directory can be moved with
NYARL_ANDROID_KEYS_DIR). The debug APK keeps using ~/.android/debug.keystore.
The version comes from nyarl/Cargo.toml and is written into the manifest.
"""
import argparse
from collections import namedtuple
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
DEBUG_ALIAS = "androiddebugkey"
PLATFORM = "android-35"
BUILD_TOOLS = "35.0.0"
DEFAULT_NDK = "28.2.13676358"

# One entry per packaged ABI: rust target, NDK clang prefix (armv7 spells its triple armv7a) and
# the tag in the APK name and in lib/<abi>/. The arm64 tag stays "arm64": the default build is
# still target/android/Nyarl-Room-arm64.apk.
Abi = namedtuple("Abi", "rust clang apk")
ABIS = {
    "arm64-v8a": Abi("aarch64-linux-android", "aarch64-linux-android", "arm64"),
    "armeabi-v7a": Abi("armv7-linux-androideabi", "armv7a-linux-androideabi", "armv7"),
    "x86_64": Abi("x86_64-linux-android", "x86_64-linux-android", "x86_64"),
}
DEFAULT_ABI = "arm64-v8a"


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


def installed_targets():
    """Rust targets this toolchain can build: rustup's list, or the sysroot when rustup is absent."""
    try:
        listing = subprocess.run(["rustup", "target", "list", "--installed"], check=True,
                                 capture_output=True, text=True).stdout
        return {line.strip() for line in listing.splitlines() if line.strip()}
    except (OSError, subprocess.CalledProcessError):
        sysroot = subprocess.run(["rustc", "--print", "sysroot"], check=True,
                                 capture_output=True, text=True).stdout.strip()
        libs = Path(sysroot) / "lib" / "rustlib"
        return {entry.name for entry in libs.iterdir() if entry.is_dir()} if libs.is_dir() else set()


def select_abis(requested):
    """Requested ABIs that this machine can build; the rest are skipped with the exact rustup command."""
    names = [name for group in requested for name in group.split(",") if name.strip()]
    if "all" in names:
        names = list(ABIS)
    unknown = [name for name in names if name not in ABIS]
    if unknown:
        die("unknown ABI: " + ", ".join(unknown) + " (choose from " + ", ".join(ABIS) + ", or all)")
    wanted = list(dict.fromkeys(names)) or [DEFAULT_ABI]
    installed = installed_targets()
    chosen, skipped = [], []
    for name in wanted:
        chosen.append(name) if ABIS[name].rust in installed else skipped.append(name)
    for name in skipped:
        print(f"note: skipping {name}: rust target {ABIS[name].rust} is not installed "
              f"(rustup target add {ABIS[name].rust})", flush=True)
    if not chosen:
        die("none of the requested ABIs can be built here: "
            + ", ".join(ABIS[name].rust for name in skipped)
            + " missing (an offline machine can only build installed targets)")
    print("packaging " + ", ".join(chosen), flush=True)
    return chosen


def build_native(abi, llvm, env):
    """cargo build for one ABI; returns the .so path. TMP/TEMP stay under the crate's target tree."""
    entry = ABIS[abi]
    key = entry.rust.replace("-", "_")
    run(["cargo", "build", "--locked", "--release", "--lib", "--target", entry.rust],
        env={**env,
             f"CARGO_TARGET_{key.upper()}_LINKER": str(android_tool(llvm, entry.clang + "28-clang", "cmd")),
             f"CC_{key}": str(android_tool(llvm, "clang")),
             f"CFLAGS_{key}": f"--target={entry.clang}28",
             f"AR_{key}": str(android_tool(llvm, "llvm-ar"))})
    return ROOT / "target" / entry.rust / "release/libnyarl.so"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sdk", default=os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT"),
                        help="Android SDK root; defaults to ANDROID_HOME or ANDROID_SDK_ROOT")
    parser.add_argument("--ndk", default=os.getenv("ANDROID_NDK_HOME") or os.getenv("ANDROID_NDK_ROOT"),
                        help=f"NDK root; defaults to ANDROID_NDK_HOME or ANDROID_NDK_ROOT, then <sdk>/ndk/{DEFAULT_NDK}")
    parser.add_argument("--abi", nargs="+", default=[DEFAULT_ABI], metavar="ABI",
                        help="ABIs to package: arm64-v8a, armeabi-v7a, x86_64, or all (default: arm64-v8a)")
    parser.add_argument("--test-apk", action="store_true", help="Also build the device interoperability test")
    parser.add_argument("--parallel-install", action="store_true", help="Build a separately installed LAN test app without interrupting the normal app")
    parser.add_argument("--debug", action="store_true", help="Also build a debuggable APK per ABI for the adb debug channel")
    args = parser.parse_args()
    if not args.sdk:
        parser.error("set ANDROID_HOME or pass --sdk")
    release = release_signing()
    version = crate_version()
    code = version_code(version)
    sdk = Path(args.sdk).resolve()
    if not sdk.is_dir():
        die(f"Android SDK not found: {sdk} (pass --sdk or set ANDROID_HOME)")
    ndk = Path(args.ndk).resolve() if args.ndk else sdk / "ndk" / DEFAULT_NDK
    if not ndk.is_dir():
        die(f"Android NDK not found: {ndk} (pass --ndk or set ANDROID_NDK_HOME)")
    host = "windows-x86_64" if WIN else ("darwin-x86_64" if platform.system() == "Darwin" else "linux-x86_64")
    llvm = ndk / "toolchains/llvm/prebuilt" / host / "bin"
    if not llvm.is_dir():
        die(f"NDK clang toolchain not found: {llvm} (NDK {ndk} has no {host} prebuilt)")
    tools = sdk / "build-tools" / BUILD_TOOLS
    if not tools.is_dir():
        die(f"Android build-tools {BUILD_TOOLS} not found: {tools}")
    android = sdk / "platforms" / PLATFORM / "android.jar"
    if not android.is_file():
        die(f"{android} not found: install SDK platform {PLATFORM}")
    abis = select_abis(args.abi)
    OUT.mkdir(parents=True, exist_ok=True)
    native_tmp = OUT / "native-tmp"
    native_tmp.mkdir(exist_ok=True)
    env = dict(os.environ)
    env.update({k: str(native_tmp) for k in ("TMP", "TEMP", "TMPDIR")})
    env.update({
        "CARGO_PROFILE_RELEASE_LTO": "false",
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16",
    })
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        stage = Path(tmp)
        def package(label, manifest, src, keys, abi=None, native=None, app=False, classpath=None):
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
                    if native is None or not native.is_file():
                        die(f"native library for {abi} is missing: {native}")
                    apk.write(native, f"lib/{abi}/libnyarl.so", zipfile.ZIP_STORED)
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
        jars = []
        for abi in abis:
            print(f"building {abi} ({ABIS[abi].rust})", flush=True)
            native = build_native(abi, llvm, env)
            main_label = "Nyarl-Room-"+ABIS[abi].apk+suffix
            jars.append(package(main_label, manifest, APP/"src", release, abi, native, app=True))
            if args.debug:
                debug_manifest = stage/("app-manifest-debug-"+abi+".xml")
                debug_manifest.write_text(manifest.read_text(encoding="utf8")
                    .replace("<application ","<application android:debuggable=\"true\" ",1),encoding="utf8")
                package(main_label+"-debug",debug_manifest,APP/"src",debug_signing(),abi,native,app=True)
        if args.test_apk:
            package("Room-Interop-Test"+suffix,test_manifest,APP/"test/src",release,classpath=jars[0])


if __name__ == "__main__":
    main()
