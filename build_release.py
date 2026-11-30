import argparse
import ctypes
import hashlib
import secrets
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUILD_DIR = ROOT / "build"
DIST_ROOT = ROOT / "dist"
RELEASE_DIR = DIST_ROOT / "AntiRAT"
SETUP_EXE = DIST_ROOT / "AntiRAT_Setup.exe"

COMPRESS_ALGORITHM_LZMS = 5


def run_step(cmd: list[str], cwd: Path = ROOT) -> None:
    res = subprocess.run(cmd, cwd=str(cwd))
    if res.returncode != 0:
        raise SystemExit(res.returncode)


def write_sealed_endpoints(endpoints: list[str], target_py: Path, pinned_pubkey_b64: str = "") -> None:
    if not pinned_pubkey_b64 and target_py.is_file():
        for ln in target_py.read_text(encoding="utf-8", errors="ignore").splitlines():
            if ln.startswith("PINNED_ED25519_PUBKEY_B64"):
                _, val = ln.split("=", 1)
                pinned_pubkey_b64 = val.strip().strip('"').strip("'")
                break
    key = secrets.token_bytes(32)
    blobs = []
    for ep in endpoints:
        clean = ep.strip().rstrip("/")
        if not clean:
            continue
        raw = clean.encode("ascii")
        blobs.append(list(bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))))

    lines = [
        "import os",
        "import threading",
        "import httpx",
        "",
        f"_MASK = bytes({list(key)})",
        "_SEALED_NODES: tuple[bytes, ...] = (",
    ]
    for b in blobs:
        lines.append(f"    bytes({b}),")
    lines.extend(
        [
            ")",
            "",
            "_LOCK = threading.Lock()",
            "_CACHED_NODE: str | None = None",
            f'PINNED_ED25519_PUBKEY_B64 = "{pinned_pubkey_b64}"',
            "",
            "",
            "def _unseal(blob: bytes) -> str:",
            "    if not blob or not _MASK:",
            '        return ""',
            '    return bytes(b ^ _MASK[i % len(_MASK)] for i, b in enumerate(blob)).decode("ascii", errors="ignore").rstrip("/")',
            "",
            "",
            "def candidate_endpoints() -> list[str]:",
            '    env_ep = os.environ.get("ANTIRAT_CLOUD_ENDPOINT", "").strip().rstrip("/")',
            '    if env_ep.startswith(("https://", "http://")):',
            "        return [env_ep]",
            "    out = []",
            "    for b in _SEALED_NODES:",
            "        u = _unseal(b)",
            '        if u.startswith(("https://", "http://")):',
            "            out.append(u)",
            "    return out",
            "",
            "",
            "def resolve_cloud_endpoint() -> str:",
            "    global _CACHED_NODE",
            "    with _LOCK:",
            "        if _CACHED_NODE:",
            "            return _CACHED_NODE",
            "    cands = candidate_endpoints()",
            "    if not cands:",
            '        return ""',
            "    if len(cands) == 1:",
            "        with _LOCK:",
            "            _CACHED_NODE = cands[0]",
            "        return cands[0]",
            "    for url in cands:",
            "        try:",
            "            with httpx.Client(timeout=2.5) as client:",
            '                r = client.get(f"{url}/api/v1/health")',
            '                if r.status_code == 200 and r.json().get("ok") is True:',
            "                    with _LOCK:",
            "                        _CACHED_NODE = url",
            "                    return url",
            "        except Exception:",
            "            continue",
            "    return cands[0]",
            "",
        ]
    )
    target_py.write_text("\n".join(lines), encoding="utf-8")


def lzms_compress(data: bytes) -> bytes:
    cabinet = ctypes.windll.cabinet
    h_comp = ctypes.c_void_p()
    if not cabinet.CreateCompressor(COMPRESS_ALGORITHM_LZMS, None, ctypes.byref(h_comp)):
        raise RuntimeError("CreateCompressor(LZMS) failed")
    try:
        comp_size = ctypes.c_size_t(0)
        cabinet.Compress(h_comp, data, len(data), None, 0, ctypes.byref(comp_size))
        out_buf = ctypes.create_string_buffer(comp_size.value)
        final_size = ctypes.c_size_t(0)
        if not cabinet.Compress(h_comp, data, len(data), out_buf, comp_size.value, ctypes.byref(final_size)):
            raise RuntimeError("Compress(LZMS) failed")
        return out_buf.raw[: final_size.value]
    finally:
        cabinet.CloseCompressor(h_comp)


def build_self_extracting_installer(stub_exe: Path, source_dir: Path, output_exe: Path) -> None:
    files = sorted(p for p in source_dir.rglob("*") if p.is_file())
    chunks = [struct.pack("<I", len(files))]
    for fpath in files:
        rel_utf8 = fpath.relative_to(source_dir).as_posix().replace("/", "\\").encode("utf-8")
        fbytes = fpath.read_bytes()
        chunks.append(struct.pack("<I", len(rel_utf8)))
        chunks.append(rel_utf8)
        chunks.append(struct.pack("<Q", len(fbytes)))
        chunks.append(fbytes)

    raw_stream = b"".join(chunks)
    comp_stream = lzms_compress(raw_stream)
    digest = hashlib.sha256(comp_stream).digest()

    stub_bytes = stub_exe.read_bytes()
    payload_offset = len(stub_bytes)
    trailer = struct.pack(
        "<QQQ32s8s",
        payload_offset,
        len(comp_stream),
        len(raw_stream),
        digest,
        b"ARINST01",
    )

    output_exe.parent.mkdir(parents=True, exist_ok=True)
    with open(output_exe, "wb") as fout:
        fout.write(stub_bytes)
        fout.write(comp_stream)
        fout.write(trailer)


def locate_built_exe(name: str) -> Path:
    direct = BUILD_DIR / name
    if direct.exists():
        return direct
    rel = BUILD_DIR / "Release" / name
    if rel.exists():
        return rel
    raise FileNotFoundError(f"Missing compiled binary: {name}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cloud-endpoint", action="append", default=[])
    parser.add_argument("--skip-pyinstaller", action="store_true")
    args = parser.parse_args()

    if args.cloud_endpoint:
        write_sealed_endpoints(args.cloud_endpoint, ROOT / "cloud_endpoints.py")

    for stale in (BUILD_DIR / "launcher_pins.hpp", BUILD_DIR / "integrity_pins.py"):
        if stale.exists():
            stale.unlink()

    cmake_cfg = ["cmake", "-S", str(ROOT), "-B", str(BUILD_DIR), "-DCMAKE_BUILD_TYPE=Release"]
    if not (BUILD_DIR / "CMakeCache.txt").exists() and shutil.which("ninja"):
        cmake_cfg.extend(["-G", "Ninja"])
    run_step(cmake_cfg)
    run_step(["cmake", "--build", str(BUILD_DIR), "--config", "Release"])

    engine_bin = locate_built_exe("antirat.exe")
    engine_sha = hashlib.sha256(engine_bin.read_bytes()).hexdigest()
    try:
        shield_bin = locate_built_exe("antirat_shield.dll")
        shield_sha = hashlib.sha256(shield_bin.read_bytes()).hexdigest()
    except FileNotFoundError:
        shield_bin = None
        shield_sha = ""

    pins_py = BUILD_DIR / "integrity_pins.py"
    pins_py.write_text(
        f'ENGINE_EXE_SHA256 = "{engine_sha}"\nSHIELD_DLL_SHA256 = "{shield_sha}"\n',
        encoding="utf-8",
    )

    if not args.skip_pyinstaller:
        icon_path = ROOT / "assets" / "antirat.ico"
        pyi_cmd = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--windowed",
            "--onedir",
            "--name",
            "antirat_ui",
            "--specpath",
            str(BUILD_DIR),
            "--icon",
            str(icon_path),
            "--collect-data",
            "webview",
            "--copy-metadata",
            "pywebview",
            "--exclude-module",
            "PyQt5",
            "--exclude-module",
            "PyQt6",
            "--exclude-module",
            "PySide2",
            "--exclude-module",
            "PySide6",
            "--exclude-module",
            "qtpy",
            "--exclude-module",
            "numpy",
            "--exclude-module",
            "scipy",
            "--exclude-module",
            "pandas",
            "--exclude-module",
            "matplotlib",
            "--exclude-module",
            "IPython",
            "--exclude-module",
            "tkinter",
            "--exclude-module",
            "PIL",
            "--hidden-import",
            "webview.platforms.edgechromium",
            "--hidden-import",
            "webview.platforms.winforms",
            "--hidden-import",
            "clr",
            "--hidden-import",
            "antirat_ui_html",
            "--hidden-import",
            "cloud_endpoints",
            "--hidden-import",
            "rat_static_inspector",
            "--hidden-import",
            "yara",
            "--hidden-import",
            "httpx",
            "--hidden-import",
            "dnfile",
            "--hidden-import",
            "pefile",
            "--hidden-import",
            "capstone",
            "--hidden-import",
            "Crypto",
            "--hidden-import",
            "cryptography.hazmat.primitives.asymmetric.ed25519",
        ]
        if (ROOT / "ui_guard.py").is_file():
            pyi_cmd.extend(["--paths", str(BUILD_DIR), "--hidden-import", "ui_guard", "--hidden-import", "integrity_pins"])
        pyi_cmd.append(str(ROOT / "antirat_gui.py"))
        run_step(pyi_cmd)

        if RELEASE_DIR.exists():
            shutil.rmtree(RELEASE_DIR)
        shutil.move(str(DIST_ROOT / "antirat_ui"), str(RELEASE_DIR))
    else:
        RELEASE_DIR.mkdir(parents=True, exist_ok=True)

    ui_sha = ""
    ui_exe = RELEASE_DIR / "antirat_ui.exe"
    if ui_exe.is_file():
        ui_sha = hashlib.sha256(ui_exe.read_bytes()).hexdigest()

    if ui_sha:
        internal_pins_lines: list[str] = []
        internal_dir = RELEASE_DIR / "_internal"
        if internal_dir.is_dir():
            for fp in sorted(internal_dir.rglob("*")):
                if fp.is_file() and fp.suffix.lower() in (".dll", ".pyd", ".exe", ".zip"):
                    rel = fp.relative_to(internal_dir).as_posix().replace('"', '\\"')
                    fsha = hashlib.sha256(fp.read_bytes()).hexdigest()
                    internal_pins_lines.append(f'    {{L"{rel}", "{fsha}"}},')

        pins_hpp = BUILD_DIR / "launcher_pins.hpp"
        pins_content = [
            "#pragma once",
            f'#define ANTIRAT_PINNED_UI_SHA256 "{ui_sha}"',
            f'#define ANTIRAT_PINNED_ENGINE_SHA256 "{engine_sha}"',
        ]
        if shield_sha:
            pins_content.append(f'#define ANTIRAT_PINNED_SHIELD_SHA256 "{shield_sha}"')
        if internal_pins_lines:
            pins_content.append("#define ANTIRAT_HAS_INTERNAL_PINS 1")
            pins_content.append("struct InternalPinEntry { const wchar_t* rel; const char* sha256; };")
            pins_content.append("static constexpr InternalPinEntry kInternalPins[] = {")
            pins_content.extend(internal_pins_lines)
            pins_content.append("};")
        pins_hpp.write_text("\n".join(pins_content) + "\n", encoding="utf-8")
        for obj in BUILD_DIR.rglob("gui_launcher.cpp.obj"):
            obj.unlink(missing_ok=True)
        run_step(["cmake", "--build", str(BUILD_DIR), "--config", "Release", "--target", "antirat_gui"])

    shutil.copy2(engine_bin, RELEASE_DIR / "antirat.exe")
    shutil.copy2(locate_built_exe("antirat_gui.exe"), RELEASE_DIR / "antirat_gui.exe")
    shutil.copy2(locate_built_exe("antirat_uninstaller.exe"), RELEASE_DIR / "Uninstall.exe")
    if shield_bin is not None:
        shutil.copy2(shield_bin, RELEASE_DIR / "antirat_shield.dll")
    shutil.copytree(ROOT / "rules", RELEASE_DIR / "rules", dirs_exist_ok=True)
    shutil.copytree(ROOT / "assets", RELEASE_DIR / "assets", dirs_exist_ok=True)

    build_self_extracting_installer(
        locate_built_exe("antirat_installer_stub.exe"),
        RELEASE_DIR,
        SETUP_EXE,
    )

    print(f"Release folder:  {RELEASE_DIR}")
    print(f"Setup installer: {SETUP_EXE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
