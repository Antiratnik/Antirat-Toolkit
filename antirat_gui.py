import argparse
import base64
import ctypes
from ctypes import wintypes
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from pathlib import Path
from typing import Any

APP_VERSION = "1.2.0"
APP_MODEL_ID = "AntiRAT.Toolkit.Desktop.v1"
if os.name == "nt":
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_MODEL_ID)
    except Exception:
        pass

import httpx
import webview
import yara
from cloud_endpoints import resolve_cloud_endpoint
from rat_static_inspector import (
    create_tls_ssl_context,
    decrypt_quarantine_arq2_in_memory,
    download_die_portable,
    download_ilspy_portable,
    get_app_root,
    inspect_bytes_static,
    inspect_file_static,
    load_target_bytes_in_memory,
    pack_winzip_aes256_in_memory,
    resolve_die_cli,
    resolve_ilspy_cli,
    unpack_archive_buffer_in_memory,
    unpack_zip_buffer_in_memory,
)

BASE_DIR = get_app_root()
ENGINE_EXE = BASE_DIR / "build" / "antirat.exe"
if not ENGINE_EXE.exists() and (BASE_DIR / "antirat.exe").exists():
    ENGINE_EXE = BASE_DIR / "antirat.exe"

GUI_LAUNCHER_EXE = BASE_DIR / "build" / "antirat_gui.exe"
if not GUI_LAUNCHER_EXE.exists() and (BASE_DIR / "antirat_gui.exe").exists():
    GUI_LAUNCHER_EXE = BASE_DIR / "antirat_gui.exe"

RULES_DIR = BASE_DIR / "rules"
ASSETS_DIR = BASE_DIR / "assets"
ICON_ICO = ASSETS_DIR / "antirat.ico"
ICON_PNG = ASSETS_DIR / "antirat_icon.png"
SETTINGS_FILE = BASE_DIR / "settings.json"
QUARANTINE_DIR = ENGINE_EXE.parent / "quarantine"
QUARANTINE_MANIFEST = QUARANTINE_DIR / "manifest.jsonl"

from contextlib import nullcontext
try:
    from ui_guard import RuntimeGuard as _RuntimeGuardCls
    RUNTIME_GUARD = _RuntimeGuardCls(BASE_DIR, ENGINE_EXE, GUI_LAUNCHER_EXE, RULES_DIR)
except ImportError:
    class _NoopGuard:
        def activate(self) -> None:
            pass
        def set_tamper_callback(self, callback) -> None:
            pass
        def release_all(self) -> None:
            pass
        def writable_rules(self):
            return nullcontext()
        def fallback_engine_cmd(self, base_cmd: list[str], quarantine_dir: Path):
            return nullcontext(base_cmd)
    RUNTIME_GUARD = _NoopGuard()

DEFAULT_SETTINGS = {
    "scan_memory": True,
    "deep_scan": True,
    "dump_memory": False,
    "use_ilspy": True,
    "theme": "dark",
    "anon_telemetry": True,
    "anon_install_token": "",
    "watchdog_enabled": False,
    "exclusions": [],
}

HUMAN_CATEGORY_MAP = {
    "rat_yara_match": "Обнаружен RAT по сигнатуре",
    "rat_structural_crypto": "Обнаружен RAT по сертификату или конфигу",
    "rat_mem_injection": "Инжект RAT в память процесса",
    "amsi_etw_bypass": "Патч AMSI / ETW в памяти процесса",
    "hvnc_hidden_desktop": "Активная скрытая сессия HVNC",
    "rat_mutex_or_pipe": "Активный мьютекс или канал RAT",
    "critical_proc_bsod": "Процесс с защитой от завершения (BSOD)",
    "rat_pe_crypter": "Криптованный или защищённый бинарник RAT",
    "rat_behavior_fusion": "Вредоносная команда запуска RAT",
    "rat_network_c2": "Активное соединение с C2-сервером",
    "wmi_rat_persist": "Закрепление RAT через подписку WMI",
    "com_or_uac_hijack": "Перехват COM / обход UAC",
    "uac_or_defender_sabotage": "Саботаж политик безопасности",
    "rat_artifact_drop": "Артефакт работы RAT / кейлоггера",
    "defender_tamper": "Исключение в Windows Defender для файла RAT",
    "scheduled_task": "Автозапуск RAT через Планировщик заданий",
    "usb_worm_lnk": "USB-червь RAT на съёмном носителе",
    "registry_persist": "Автозапуск RAT в реестре",
    "startup_file": "Исполняемый модуль RAT в автозагрузке",
    "service_persist": "Служба Windows, запускающая RAT",
    "hosts_hijack": "Блокировка доменов АВ в файле hosts",
    "bootkit_integrity": "Угроза целостности загрузки / Буткит",
    "winlocker_threat": "Винлокер (блокировщик Windows)",
}


def humanize_family_name(raw_fam: str) -> str:
    if not raw_fam:
        return ""
    s = raw_fam
    for prefix in (
        "Windows.RAT.",
        "Windows.Trojan.",
        "Multi.Trojan.",
        "Windows_RAT_",
        "Windows_Trojan_",
        "Multi_Trojan_",
        "RAT.",
    ):
        if s.startswith(prefix):
            s = s[len(prefix) :]
    s = re.sub(r"_[0-9a-f]{6,10}$", "", s)
    return s.replace("_", " ").strip()


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def hidden_startupinfo():
    si = None
    flags = 0
    if os.name == "nt":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        flags = subprocess.CREATE_NO_WINDOW
    return si, flags


def load_icon_data_uri() -> str:
    if ICON_PNG.exists():
        b64 = base64.b64encode(ICON_PNG.read_bytes()).decode("ascii")
        return f"data:image/png;base64,{b64}"
    return ""


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _PROPERTYKEY(ctypes.Structure):
    _fields_ = [("fmtid", _GUID), ("pid", wintypes.DWORD)]


class _PROPVARIANT(ctypes.Structure):
    _fields_ = [
        ("vt", wintypes.USHORT),
        ("wReserved1", wintypes.USHORT),
        ("wReserved2", wintypes.USHORT),
        ("wReserved3", wintypes.USHORT),
        ("pwszVal", wintypes.LPWSTR),
        ("pad", ctypes.c_uint64),
    ]


def _resolve_window_hwnd(win_obj: Any, fallback_title: str) -> int:
    try:
        native = getattr(win_obj, "native", None)
        if native is not None and hasattr(native, "Handle"):
            h = int(native.Handle.ToInt64())
            if h:
                return h
    except Exception:
        pass
    try:
        return int(ctypes.windll.user32.FindWindowW(None, fallback_title) or 0)
    except Exception:
        return 0


def set_win32_titlebar_dark(hwnd: int, is_dark: bool) -> None:
    if os.name != "nt" or not hwnd:
        return
    try:
        val = ctypes.c_int(1 if is_dark else 0)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(wintypes.HWND(hwnd), 20, ctypes.byref(val), ctypes.sizeof(val))
    except Exception:
        pass


def apply_win32_taskbar_and_window_icon(win_obj: Any, window_title: str, is_dark: bool = True) -> None:
    if os.name != "nt":
        return
    try:
        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32
        IMAGE_ICON = 1
        LR_LOADFROMFILE = 0x0010
        WM_SETICON = 0x0080
        ICON_SMALL = 0
        ICON_BIG = 1
        GCLP_HICON = -14
        GCLP_HICONSM = -34

        set_cls_ptr = getattr(user32, "SetClassLongPtrW", user32.SetClassLongW)

        hwnd = 0
        for _ in range(40):
            hwnd = _resolve_window_hwnd(win_obj, window_title)
            if hwnd:
                break
            time.sleep(0.05)

        if not hwnd:
            return

        set_win32_titlebar_dark(hwnd, is_dark)

        if ICON_ICO.exists():
            ico_str = str(ICON_ICO.resolve())
            h_big = user32.LoadImageW(None, ico_str, IMAGE_ICON, 256, 256, LR_LOADFROMFILE)
            if not h_big:
                h_big = user32.LoadImageW(None, ico_str, IMAGE_ICON, 48, 48, LR_LOADFROMFILE)
            h_sml = user32.LoadImageW(None, ico_str, IMAGE_ICON, 16, 16, LR_LOADFROMFILE)

            if h_big:
                user32.SendMessageW(wintypes.HWND(hwnd), WM_SETICON, ICON_BIG, h_big)
                set_cls_ptr(wintypes.HWND(hwnd), GCLP_HICON, h_big)
            if h_sml:
                user32.SendMessageW(wintypes.HWND(hwnd), WM_SETICON, ICON_SMALL, h_sml)
                set_cls_ptr(wintypes.HWND(hwnd), GCLP_HICONSM, h_sml)

            iid_prop = _GUID(
                0x886D8EEB,
                0x8CF2,
                0x4446,
                (ctypes.c_ubyte * 8)(0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99),
            )
            fmt_app = _GUID(
                0x9F4C2855,
                0x9F79,
                0x4B39,
                (ctypes.c_ubyte * 8)(0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3),
            )
            pkey_icon = _PROPERTYKEY(fmt_app, 3)
            pkey_name = _PROPERTYKEY(fmt_app, 4)
            pkey_id = _PROPERTYKEY(fmt_app, 5)

            store_ptr = ctypes.c_void_p()
            if shell32.SHGetPropertyStoreForWindow(
                wintypes.HWND(hwnd), ctypes.byref(iid_prop), ctypes.byref(store_ptr)
            ) == 0 and store_ptr.value:
                vtbl = ctypes.cast(
                    ctypes.cast(store_ptr, ctypes.POINTER(ctypes.c_void_p))[0],
                    ctypes.POINTER(ctypes.c_void_p),
                )
                fn_set = ctypes.WINFUNCTYPE(
                    ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(_PROPERTYKEY), ctypes.POINTER(_PROPVARIANT)
                )(vtbl[6])
                fn_commit = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p)(vtbl[7])
                fn_release = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(vtbl[2])

                for pk, text_val in (
                    (pkey_id, APP_MODEL_ID),
                    (pkey_icon, f"{ico_str},0"),
                    (pkey_name, window_title),
                ):
                    pv = _PROPVARIANT()
                    pv.vt = 31
                    pv.pwszVal = text_val
                    fn_set(store_ptr, ctypes.byref(pk), ctypes.byref(pv))
                fn_commit(store_ptr)
                fn_release(store_ptr)
    except Exception:
        pass


def set_win32_clipboard_text(text: str) -> bool:
    if os.name != "nt":
        return False
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL

    raw = (text or "").encode("utf-16le") + b"\x00\x00"
    if not user32.OpenClipboard(None):
        return False
    try:
        user32.EmptyClipboard()
        h_mem = kernel32.GlobalAlloc(0x0002, len(raw))
        if not h_mem:
            return False
        ptr = kernel32.GlobalLock(h_mem)
        if not ptr:
            return False
        ctypes.memmove(ptr, raw, len(raw))
        kernel32.GlobalUnlock(h_mem)
        return bool(user32.SetClipboardData(13, h_mem))
    finally:
        user32.CloseClipboard()


class _OPENFILENAMEW(ctypes.Structure):
    _fields_ = [
        ("lStructSize", wintypes.DWORD),
        ("hwndOwner", wintypes.HWND),
        ("hInstance", wintypes.HINSTANCE),
        ("lpstrFilter", ctypes.c_void_p),
        ("lpstrCustomFilter", ctypes.c_void_p),
        ("nMaxCustFilter", wintypes.DWORD),
        ("nFilterIndex", wintypes.DWORD),
        ("lpstrFile", ctypes.c_void_p),
        ("nMaxFile", wintypes.DWORD),
        ("lpstrFileTitle", ctypes.c_void_p),
        ("nMaxFileTitle", wintypes.DWORD),
        ("lpstrInitialDir", wintypes.LPCWSTR),
        ("lpstrTitle", wintypes.LPCWSTR),
        ("Flags", wintypes.DWORD),
        ("nFileOffset", wintypes.WORD),
        ("nFileExtension", wintypes.WORD),
        ("lpstrDefExt", wintypes.LPCWSTR),
        ("lCustData", ctypes.c_size_t),
        ("lpfnHook", ctypes.c_void_p),
        ("lpTemplateName", wintypes.LPCWSTR),
        ("pvReserved", ctypes.c_void_p),
        ("dwReserved", wintypes.DWORD),
        ("FlagsEx", wintypes.DWORD),
    ]


def open_native_file_dialog(owner_hwnd: int) -> str | None:
    if os.name != "nt":
        return None
    buf_file = ctypes.create_unicode_buffer(4096)
    filter_spec = (
        "Исполняемые файлы и архивы (*.exe;*.dll;*.scr;*.zip;*.rar;*.7z;*.bat;*.cmd;*.ps1;*.vbs;*.js;*.hta;*.lnk;*.bin)\0"
        "*.exe;*.dll;*.scr;*.zip;*.rar;*.7z;*.bat;*.cmd;*.ps1;*.vbs;*.js;*.hta;*.lnk;*.bin\0"
        "Все файлы (*.*)\0*.*\0\0"
    )
    buf_filter = ctypes.create_unicode_buffer(filter_spec)
    ofn = _OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(_OPENFILENAMEW)
    ofn.hwndOwner = wintypes.HWND(owner_hwnd) if owner_hwnd else None
    ofn.lpstrFilter = ctypes.addressof(buf_filter)
    ofn.nFilterIndex = 1
    ofn.lpstrFile = ctypes.addressof(buf_file)
    ofn.nMaxFile = len(buf_file)
    ofn.lpstrTitle = "Выберите файл или архив для анализа"
    ofn.Flags = 0x00000004 | 0x00000008 | 0x00000800 | 0x00001000 | 0x00080000 | 0x00100000

    comdlg32 = ctypes.windll.comdlg32
    comdlg32.GetOpenFileNameW.argtypes = [ctypes.POINTER(_OPENFILENAMEW)]
    comdlg32.GetOpenFileNameW.restype = wintypes.BOOL
    if comdlg32.GetOpenFileNameW(ctypes.byref(ofn)):
        val = buf_file.value.strip()
        return val or None
    return None


def is_safe_local_regular_file(path_str: str) -> tuple[bool, Path | None, str]:
    raw = str(path_str or "").strip().strip('"')
    if not raw or "\x00" in raw:
        return False, None, "Некорректный путь к файлу."
    if raw.startswith("\\\\"):
        if not (raw.startswith("\\\\?\\") and len(raw) > 6 and raw[4].isalpha() and raw[5] == ":"):
            return False, None, "Сетевые UNC-пути и системные устройства запрещены в целях безопасности."
    p = Path(raw)
    try:
        if p.is_symlink():
            return False, None, "Символические ссылки не допускаются для прямой проверки."
        if not p.exists() or not p.is_file():
            return False, None, "Файл не найден на диске."
        return True, p, ""
    except Exception:
        return False, None, "Не удалось получить доступ к указанному файлу."


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def solve_pow_stamp(challenge_id: str, expires_at: int, difficulty: int) -> str:
    prefix = f"{challenge_id}:{expires_at}:{difficulty}:"
    prefix_bytes = prefix.encode("ascii")
    counter = 0
    while counter < 20_000_000:
        cand = str(counter)
        h = hashlib.sha256(prefix_bytes + cand.encode("ascii")).digest()
        if leading_zero_bits(h) >= difficulty:
            return cand
        counter += 1
    raise RuntimeError("Не удалось вычислить защитную метку отправки.")


def summarize_raw_inspection(raw: dict[str, Any], display_name: str, full_path_str: str = "") -> dict[str, Any]:
    verdict_code = raw.get("verdict", "CLEAN")
    yara_hits = [h.get("rule", "") for h in raw.get("rat_yara_hits", [])]

    rat_info = raw.get("rat_analysis") or {}
    cfg = rat_info.get("extracted_config") or {}
    sub_cfg = cfg.get("config") if isinstance(cfg.get("config"), dict) else cfg

    c2_items = []
    for src in (cfg, sub_cfg):
        if not isinstance(src, dict):
            continue
        for key in ("http_c2_primary", "http_c2_backup", "http_c2_fallback", "c2_url", "hosts", "Hosts", "c2_endpoints"):
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                c2_items.append(val.strip())
            elif isinstance(val, list):
                c2_items.extend(str(x) for x in val if x)

        host = src.get("tcp_c2_host") or src.get("tcp_host")
        port = src.get("tcp_c2_port") or src.get("tcp_port")
        if host and port:
            c2_items.append(f"{host}:{port}")

    if cfg.get("spreadsheet_ids"):
        c2_items.append("Google Sheets C2: " + ", ".join(cfg["spreadsheet_ids"]))
    if raw.get("telegram_rat_c2_tokens"):
        c2_items.append("Telegram Bot API C2")
    if raw.get("discord_rat_c2_webhooks"):
        c2_items.append("Discord Webhook C2")

    raw_fam = cfg.get("rat_family") or cfg.get("family") or (yara_hits[0] if yara_hits else "")
    family = humanize_family_name(raw_fam)
    size_mb = round(int(raw.get("file_size", 0)) / (1024 * 1024), 2)

    analyzed_obj = raw.get("analyzed_object") or display_name
    inner_file = ""
    if "::" in analyzed_obj:
        _, inner_file = analyzed_obj.split("::", 1)
        disp_name = display_name
    else:
        disp_name = Path(analyzed_obj).name if ("\\" in analyzed_obj or "/" in analyzed_obj) else analyzed_obj

    return {
        "ok": True,
        "file_name": disp_name,
        "inner_file": inner_file,
        "file_path": full_path_str,
        "size_mb": size_mb,
        "sha256": raw.get("sha256_core", ""),
        "verdict": verdict_code,
        "family": family,
        "die_detects": raw.get("die_detects", []),
        "c2_list": list(dict.fromkeys(c2_items)),
        "telegram_tokens": raw.get("telegram_rat_c2_tokens", []),
        "discord_webhooks": raw.get("discord_rat_c2_webhooks", []),
        "yara_hits": yara_hits,
        "extracted_config": cfg,
        "ilspy_used": bool(raw.get("ilspy_used", False)),
        "csharp_preview": str(((rat_info.get("ilspy") or {}).get("csharp_preview")) or ""),
    }


class _TrayWatchdogController:
    def __init__(self, backend: "AntiRatBackend"):
        self.backend = backend
        self._stop_ev = threading.Event()
        self._tray_thread: threading.Thread | None = None
        self._scan_thread: threading.Thread | None = None
        self._hwnd = None
        self._nid = None
        self._nid_lock = threading.Lock()
        self._wndproc_ref = None
        self._safe_locker_pids: set[int] = set()
        self.force_exit = False

    def restore_main_window(self, switch_to_scan: bool = False) -> None:
        if self.backend._window is not None:
            try:
                self.backend._window.show()
                self.backend._window.restore()
            except Exception:
                pass
        if os.name == "nt":
            try:
                u32 = ctypes.WinDLL("user32")
                u32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
                u32.FindWindowW.restype = wintypes.HWND
                u32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
                u32.SetForegroundWindow.argtypes = [wintypes.HWND]
                hwnd_main = u32.FindWindowW(None, "AntiRAT v1.2")
                if hwnd_main:
                    u32.ShowWindow(hwnd_main, 9)
                    u32.SetForegroundWindow(hwnd_main)
            except Exception:
                pass
        if self.backend._window is not None:
            try:
                flag = "true" if switch_to_scan else "false"
                self.backend._window.evaluate_js(f"if(window.syncWatchdogFindings) window.syncWatchdogFindings({flag});")
            except Exception:
                pass

    def start(self) -> None:
        if os.name != "nt":
            return
        if self._tray_thread and self._tray_thread.is_alive():
            return
        self._stop_ev.clear()
        self._tray_thread = threading.Thread(target=self._run_tray_loop, daemon=True)
        self._tray_thread.start()
        if not (self._scan_thread and self._scan_thread.is_alive()):
            self._scan_thread = threading.Thread(target=self._run_watchdog_loop, daemon=True)
            self._scan_thread.start()

    def stop(self) -> None:
        self._stop_ev.set()
        if os.name == "nt" and self._hwnd:
            try:
                ctypes.windll.user32.PostMessageW(self._hwnd, 0x0010, 0, 0)
            except Exception:
                pass

    def show_balloon(self, title: str, text: str, is_warn: bool = False) -> None:
        if os.name != "nt":
            return
        try:
            with self._nid_lock:
                if not self._nid:
                    return
                self._nid.uFlags = 0x10
                self._nid.dwInfoFlags = 0x02 if is_warn else 0x01
                self._nid.szInfoTitle = title[:63]
                self._nid.szInfo = text[:255]
                ctypes.windll.shell32.Shell_NotifyIconW(0x01, ctypes.byref(self._nid))
        except Exception:
            pass

    def _tick_winlocker_guard(self) -> None:
        if os.name != "nt" or not ENGINE_EXE.exists():
            return
        try:
            u32 = ctypes.WinDLL("user32")
            u32.GetForegroundWindow.restype = wintypes.HWND
            u32.GetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int]
            u32.GetWindowLongPtrW.restype = ctypes.c_ssize_t
            u32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
            u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
            u32.GetSystemMetrics.argtypes = [ctypes.c_int]
            u32.BlockInput.argtypes = [wintypes.BOOL]
            u32.ClipCursor.argtypes = [wintypes.LPVOID]

            fg = u32.GetForegroundWindow()
            if not fg:
                return
            ex_style = u32.GetWindowLongPtrW(fg, -20)
            if (ex_style & 0x00000008) == 0:  # WS_EX_TOPMOST
                return

            scr_w = u32.GetSystemMetrics(0)
            scr_h = u32.GetSystemMetrics(1)
            if scr_w <= 0 or scr_h <= 0:
                return
            rc = wintypes.RECT()
            if not u32.GetWindowRect(fg, ctypes.byref(rc)):
                return
            w = rc.right - rc.left
            h = rc.bottom - rc.top
            if w < (scr_w * 85) // 100 or h < (scr_h * 85) // 100:
                return

            wpid = wintypes.DWORD(0)
            u32.GetWindowThreadProcessId(fg, ctypes.byref(wpid))
            pid = int(wpid.value)
            if pid <= 4 or pid == os.getpid() or pid in self._safe_locker_pids:
                return

            if len(self._safe_locker_pids) > 64:
                self._safe_locker_pids.clear()

            excl_path = self.backend._write_temp_exclusions()
            try:
                si, flags = hidden_startupinfo()
                cmd = [str(ENGINE_EXE), "--rescue-locker-pid", str(pid)]
                if excl_path:
                    cmd.extend(["--exclusions-file", str(excl_path)])
                proc = None
                try:
                    proc = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        startupinfo=si,
                        creationflags=flags,
                        timeout=15,
                    )
                except OSError:
                    proc = None
                if proc is None:
                    with RUNTIME_GUARD.fallback_engine_cmd(cmd, QUARANTINE_DIR) as alt_cmd:
                        if alt_cmd[0] != cmd[0]:
                            proc = subprocess.run(
                                alt_cmd,
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                startupinfo=si,
                                creationflags=flags,
                                timeout=15,
                            )
                if proc is None:
                    return
                raw = (proc.stdout or "").strip()
                data = json.loads(raw) if raw.startswith("{") else {}
                if data.get("safe", False):
                    self._safe_locker_pids.add(pid)
                elif data.get("neutralized", False):
                    u32.BlockInput(False)
                    u32.ClipCursor(None)
                    self.show_balloon(
                        "AntiRAT Watchdog",
                        "Активный винлокер заблокирован и обезврежен.",
                        is_warn=True,
                    )
                    self.restore_main_window()
                    if self.backend._window is not None:
                        try:
                            msg = json.dumps(f"Активный винлокер обезврежен: {data.get('target', pid)}")
                            self.backend._window.evaluate_js(f"if(window.showToast) showToast({msg});")
                        except Exception:
                            pass
            finally:
                if excl_path:
                    excl_path.unlink(missing_ok=True)
        except Exception:
            pass

    def _run_watchdog_loop(self) -> None:
        last_full_scan = time.monotonic() - 880.0
        while not self._stop_ev.wait(3.0):
            if not self.backend.settings.get("watchdog_enabled", False):
                continue
            self._tick_winlocker_guard()
            if time.monotonic() - last_full_scan < 900.0:
                continue
            last_full_scan = time.monotonic()
            if not ENGINE_EXE.exists():
                continue
            fd_w, w_rep_str = tempfile.mkstemp(suffix=".json", prefix="antirat_wd_")
            os.close(fd_w)
            w_rep = Path(w_rep_str)
            excl_path = self.backend._write_temp_exclusions()
            try:
                si, flags = hidden_startupinfo()
                base_cmd = [str(ENGINE_EXE), "--scan", "--low-priority", "--min-severity", "HIGH", "--report", str(w_rep)]
                if self.backend.settings.get("deep_scan", True):
                    base_cmd.append("--deep")
                if not self.backend.settings.get("scan_memory", True):
                    base_cmd.append("--no-mem")
                if excl_path:
                    base_cmd.extend(["--exclusions-file", str(excl_path)])
                proc = subprocess.run(
                    base_cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    startupinfo=si,
                    creationflags=flags,
                    timeout=180,
                )
                if (proc.returncode != 0 or not w_rep.exists() or w_rep.stat().st_size == 0):
                    with RUNTIME_GUARD.fallback_engine_cmd(base_cmd, QUARANTINE_DIR) as alt_cmd:
                        if alt_cmd[0] != base_cmd[0]:
                            subprocess.run(
                                alt_cmd,
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                startupinfo=si,
                                creationflags=flags,
                                timeout=180,
                            )
                if w_rep.exists() and w_rep.stat().st_size > 0:
                    rep = json.loads(w_rep.read_text(encoding="utf-8", errors="replace"))
                    norm = AntiRatBackend._normalize_report_findings(rep.get("findings", []))
                    if norm:
                        self.backend.set_watchdog_scan({
                            "ok": True,
                            "from_watchdog": True,
                            "elapsed_sec": round(float(rep.get("elapsed_sec", 0.0)), 1),
                            "findings": norm,
                            "ts": int(time.time()),
                        })
                        if self.backend._window is not None:
                            try:
                                self.backend._window.evaluate_js("if(window.syncWatchdogFindings) window.syncWatchdogFindings(false);")
                            except Exception:
                                pass
                        self.show_balloon(
                            "AntiRAT Watchdog",
                            f"Обнаружено угроз: {len(norm)}. Нажмите на уведомление, чтобы открыть результаты.",
                            is_warn=True,
                        )
                    else:
                        self.backend.clear_watchdog_scan()
            except Exception:
                continue
            finally:
                w_rep.unlink(missing_ok=True)
                if excl_path:
                    excl_path.unlink(missing_ok=True)

    def _run_tray_loop(self) -> None:
        u32 = ctypes.WinDLL("user32")
        s32 = ctypes.WinDLL("shell32")
        k32 = ctypes.WinDLL("kernel32")
        wm_tray = 0x8001
        wndproc_t = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [
                ("style", wintypes.UINT),
                ("lpfnWndProc", wndproc_t),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
            ]

        class NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("hWnd", wintypes.HWND),
                ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT),
                ("uCallbackMessage", wintypes.UINT),
                ("hIcon", wintypes.HICON),
                ("szTip", wintypes.WCHAR * 128),
                ("dwState", wintypes.DWORD),
                ("dwStateMask", wintypes.DWORD),
                ("szInfo", wintypes.WCHAR * 256),
                ("uVersion", wintypes.UINT),
                ("szInfoTitle", wintypes.WCHAR * 64),
                ("dwInfoFlags", wintypes.DWORD),
            ]

        k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        k32.GetModuleHandleW.restype = wintypes.HMODULE
        u32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
        u32.RegisterClassW.restype = wintypes.ATOM
        u32.CreateWindowExW.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
        ]
        u32.CreateWindowExW.restype = wintypes.HWND
        u32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT]
        u32.LoadImageW.restype = wintypes.HANDLE
        u32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
        u32.LoadIconW.restype = wintypes.HICON
        u32.CreatePopupMenu.argtypes = []
        u32.CreatePopupMenu.restype = wintypes.HMENU
        u32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
        u32.AppendMenuW.restype = wintypes.BOOL
        u32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
        u32.SetMenuDefaultItem.restype = wintypes.BOOL
        u32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.LPVOID]
        u32.TrackPopupMenu.restype = ctypes.c_int
        u32.DestroyMenu.argtypes = [wintypes.HMENU]
        u32.DestroyMenu.restype = wintypes.BOOL
        u32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
        u32.GetCursorPos.restype = wintypes.BOOL
        u32.SetForegroundWindow.argtypes = [wintypes.HWND]
        u32.SetForegroundWindow.restype = wintypes.BOOL
        u32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        u32.PostMessageW.restype = wintypes.BOOL
        u32.DestroyWindow.argtypes = [wintypes.HWND]
        u32.DestroyWindow.restype = wintypes.BOOL
        u32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        u32.DefWindowProcW.restype = ctypes.c_ssize_t
        u32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        u32.GetMessageW.restype = wintypes.BOOL
        u32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        u32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        u32.PostQuitMessage.argtypes = [ctypes.c_int]
        s32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
        s32.Shell_NotifyIconW.restype = wintypes.BOOL

        def wnd_proc(hwnd, msg, wparam, lparam):
            if msg == wm_tray:
                if lparam == 0x0405:  # NIN_BALLOONUSERCLICK
                    self.restore_main_window(switch_to_scan=True)
                elif lparam in (0x0202, 0x0203):
                    self.restore_main_window(switch_to_scan=bool(self.backend._last_watchdog_scan))
                elif lparam == 0x0205:
                    hmenu = u32.CreatePopupMenu()
                    if hmenu:
                        u32.AppendMenuW(hmenu, 0x0000, 1001, "Открыть AntiRAT")
                        u32.AppendMenuW(hmenu, 0x0000, 1003, "Быстрая проверка сейчас")
                        u32.AppendMenuW(hmenu, 0x0800, 0, None)
                        u32.AppendMenuW(hmenu, 0x0000, 1002, "Выход")
                        u32.SetMenuDefaultItem(hmenu, 1001, 0)
                        pt = wintypes.POINT()
                        u32.GetCursorPos(ctypes.byref(pt))
                        u32.SetForegroundWindow(hwnd)
                        cmd = u32.TrackPopupMenu(hmenu, 0x0100 | 0x0002, pt.x, pt.y, 0, hwnd, None)
                        u32.PostMessageW(hwnd, 0x0000, 0, 0)
                        u32.DestroyMenu(hmenu)
                        if cmd == 1001:
                            self.restore_main_window()
                        elif cmd == 1003:
                            self.restore_main_window()
                            if self.backend._window is not None:
                                try:
                                    self.backend._window.evaluate_js("if(window.triggerScanFromTray) window.triggerScanFromTray();")
                                except Exception:
                                    pass
                        elif cmd == 1002:
                            self.force_exit = True
                            self._stop_ev.set()
                            with self._nid_lock:
                                if self._nid:
                                    s32.Shell_NotifyIconW(0x02, ctypes.byref(self._nid))
                                    self._nid = None
                            if self.backend._window is not None:
                                try:
                                    self.backend._window.destroy()
                                except Exception:
                                    pass
                            u32.PostQuitMessage(0)
                return 0
            if msg == 0x0010:
                with self._nid_lock:
                    if self._nid:
                        s32.Shell_NotifyIconW(0x02, ctypes.byref(self._nid))
                        self._nid = None
                u32.DestroyWindow(hwnd)
                return 0
            if msg == 0x0002:
                u32.PostQuitMessage(0)
                return 0
            return u32.DefWindowProcW(hwnd, msg, wparam, lparam)

        cb = wndproc_t(wnd_proc)
        self._wndproc_ref = cb
        hinst = k32.GetModuleHandleW(None)
        cls_name = f"AntiRATTray_{os.getpid()}"
        wc = WNDCLASSW()
        wc.lpfnWndProc = cb
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        u32.RegisterClassW(ctypes.byref(wc))

        hwnd = u32.CreateWindowExW(0, cls_name, cls_name, 0, 0, 0, 0, 0, None, None, hinst, None)
        if not hwnd:
            return
        self._hwnd = hwnd

        hicon = None
        if ICON_ICO.exists():
            hicon = u32.LoadImageW(None, str(ICON_ICO.resolve()), 1, 16, 16, 0x0010)
        if not hicon:
            hicon = u32.LoadIconW(None, ctypes.cast(32512, wintypes.LPCWSTR))

        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = 0x01 | 0x02 | 0x04
        nid.uCallbackMessage = wm_tray
        nid.hIcon = hicon
        nid.szTip = "AntiRAT Watchdog"
        self._nid = nid
        s32.Shell_NotifyIconW(0x00, ctypes.byref(nid))

        msg = wintypes.MSG()
        while not self._stop_ev.is_set() and u32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            u32.TranslateMessage(ctypes.byref(msg))
            u32.DispatchMessageW(ctypes.byref(msg))


class AntiRatBackend:
    def __init__(self):
        self._window = None
        self._last_inspected_path: str = ""
        self._last_dropped_core: bytes = b""
        self._last_dropped_name: str = ""
        self._last_dropped_summary: dict[str, Any] | None = None
        self._last_zip_pw: str = "infected"
        self._active_scan_proc: subprocess.Popen | None = None
        self._scan_cancelled: bool = False
        self._last_scanned_folder: str = ""
        self._last_watchdog_scan: dict[str, Any] | None = None
        self._wd_lock = threading.Lock()
        self.settings = self._load_settings()
        self._tray_ctrl = _TrayWatchdogController(self)
        if self.settings.get("watchdog_enabled", False):
            self._tray_ctrl.start()

    @staticmethod
    def _normalize_report_findings(raw_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_list or []):
            cat_key = item.get("category", "")
            out.append(
                {
                    "id": idx,
                    "category": cat_key,
                    "severity": item.get("severity", "HIGH"),
                    "title": HUMAN_CATEGORY_MAP.get(cat_key, "Обнаружена потенциальная угроза"),
                    "family": humanize_family_name(item.get("family", "")),
                    "target": item.get("target", ""),
                    "file_path": item.get("file_path", ""),
                    "reason": item.get("reason", ""),
                }
            )
        return out

    def set_watchdog_scan(self, payload: dict[str, Any] | None) -> None:
        with self._wd_lock:
            self._last_watchdog_scan = payload

    def get_watchdog_scan(self) -> dict[str, Any]:
        with self._wd_lock:
            if not self._last_watchdog_scan:
                return {"ok": False}
            return dict(self._last_watchdog_scan)

    def clear_watchdog_scan(self) -> dict[str, Any]:
        with self._wd_lock:
            self._last_watchdog_scan = None
        return {"ok": True}

    def attach_window(self, window):
        self._window = window

    def _load_settings(self) -> dict:
        cfg = dict(DEFAULT_SETTINGS)
        changed = False
        if SETTINGS_FILE.exists():
            try:
                loaded = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    cfg["scan_memory"] = bool(loaded.get("scan_memory", True))
                    cfg["deep_scan"] = bool(loaded.get("deep_scan", True))
                    cfg["dump_memory"] = bool(loaded.get("dump_memory", False))
                    cfg["use_ilspy"] = bool(loaded.get("use_ilspy", True))
                    cfg["theme"] = "light" if loaded.get("theme") == "light" else "dark"
                    cfg["anon_telemetry"] = bool(loaded.get("anon_telemetry", True))
                    cfg["watchdog_enabled"] = bool(loaded.get("watchdog_enabled", False))
                    cfg["anon_install_token"] = str(loaded.get("anon_install_token", "")).strip()
                    if "cloud_url" in loaded:
                        changed = True
                    excl = loaded.get("exclusions", [])
                    if isinstance(excl, list):
                        cfg["exclusions"] = [str(x).strip() for x in excl if str(x).strip()]
            except Exception:
                pass
        if not cfg["anon_install_token"]:
            cfg["anon_install_token"] = secrets.token_hex(32)
            changed = True
        if changed:
            try:
                SETTINGS_FILE.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:
                pass
        return cfg

    def _persist_settings(self) -> None:
        SETTINGS_FILE.write_text(
            json.dumps(self.settings, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _normalized_cloud_url(self) -> str:
        return resolve_cloud_endpoint()

    def _count_signatures_info(self) -> dict:
        yar_files = list(RULES_DIR.glob("*.yar")) if RULES_DIR.exists() else []
        rule_count = 0
        for yf in yar_files:
            try:
                txt = yf.read_text(encoding="utf-8", errors="ignore")
                rule_count += sum(1 for ln in txt.splitlines() if ln.lstrip().startswith("rule "))
            except Exception:
                pass

        c2_count = 0
        c2_file = RULES_DIR / "c2_ips.txt"
        if c2_file.exists():
            try:
                for ln in c2_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    s = ln.strip()
                    if s and not s.startswith("#") and s[0].isdigit():
                        c2_count += 1
            except Exception:
                pass
        return {"yara_rules": rule_count, "c2_ips": c2_count}

    def get_app_state(self) -> dict:
        public_settings = {k: v for k, v in self.settings.items() if k != "anon_install_token"}
        return {
            "is_admin": is_admin(),
            "engine_ready": ENGINE_EXE.exists(),
            "die_installed": resolve_die_cli() is not None,
            "ilspy_installed": resolve_ilspy_cli() is not None,
            "settings": public_settings,
            "db_info": self._count_signatures_info(),
        }

    def ping_anonymous_counter(self) -> dict:
        if not self.settings.get("anon_telemetry", True):
            return {"ok": False}
        base_url = self._normalized_cloud_url()
        if not base_url:
            return {"ok": False}
        try:
            with httpx.Client(timeout=4.0, verify=create_tls_ssl_context()) as client:
                th = hashlib.sha256(self.settings["anon_install_token"].encode("ascii")).hexdigest()
                resp = client.post(f"{base_url}/api/v1/telemetry/ping", json={"token_hash": th})
                if resp.status_code == 200:
                    return {"ok": True}
        except Exception:
            pass
        return {"ok": False}

    def save_settings(self, new_cfg: dict) -> dict:
        if not isinstance(new_cfg, dict):
            return {"ok": False}
        self.settings["scan_memory"] = bool(new_cfg.get("scan_memory", True))
        self.settings["deep_scan"] = bool(new_cfg.get("deep_scan", True))
        self.settings["dump_memory"] = bool(new_cfg.get("dump_memory", False))
        self.settings["use_ilspy"] = bool(new_cfg.get("use_ilspy", True))
        self.settings["theme"] = "light" if new_cfg.get("theme") == "light" else "dark"
        self.settings["anon_telemetry"] = bool(new_cfg.get("anon_telemetry", True))
        self.settings["watchdog_enabled"] = bool(new_cfg.get("watchdog_enabled", False))
        if "exclusions" in new_cfg and isinstance(new_cfg["exclusions"], list):
            self.settings["exclusions"] = [str(x).strip() for x in new_cfg["exclusions"] if str(x).strip()]
        self._persist_settings()
        if self.settings["watchdog_enabled"]:
            self._tray_ctrl.start()
        else:
            self._tray_ctrl.stop()
        if self._window is not None:
            hwnd = _resolve_window_hwnd(self._window, "AntiRAT v1.2")
            set_win32_titlebar_dark(hwnd, self.settings["theme"] != "light")
        public_settings = {k: v for k, v in self.settings.items() if k != "anon_install_token"}
        return {"ok": True, "settings": public_settings}

    def copy_text(self, text: str) -> dict:
        return {"ok": set_win32_clipboard_text(str(text or ""))}

    def install_external_tools(self) -> dict:
        ok, msg = download_die_portable()
        return {"ok": ok, "message": msg, "die_installed": resolve_die_cli() is not None}

    def install_ilspy_tool(self) -> dict:
        ok, msg = download_ilspy_portable()
        return {"ok": ok, "message": msg, "ilspy_installed": resolve_ilspy_cli() is not None}

    @staticmethod
    def _format_file_exclusion(file_path_str: str) -> str:
        p_raw = str(file_path_str or "").strip().strip('"')
        if not p_raw:
            return ""
        p = Path(p_raw)
        try:
            if not p.is_file():
                return ""
            h = hashlib.sha256()
            with p.open("rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            return f"sha256:{h.hexdigest().lower()} | {p.name}"
        except Exception:
            return ""

    def _append_exclusion_entry(self, entry: str) -> bool:
        entry = str(entry or "").strip()
        if not entry:
            return False
        key = entry.split("|", 1)[0].strip().lower() if entry.lower().startswith("sha256:") else entry.lower()
        existing = self.settings.get("exclusions") or []
        for item in existing:
            item_s = str(item or "").strip()
            item_k = item_s.split("|", 1)[0].strip().lower() if item_s.lower().startswith("sha256:") else item_s.lower()
            if item_k == key:
                return False
        existing.append(entry)
        self.settings["exclusions"] = existing
        self._persist_settings()
        return True

    def add_exclusion_dialog(self, kind: str = "folder") -> dict:
        if not self._window:
            return {"ok": False, "cancelled": True}
        dlg_type = webview.FOLDER_DIALOG if kind == "folder" else webview.OPEN_DIALOG
        selected = self._window.create_file_dialog(dlg_type, allow_multiple=False)
        if not selected:
            return {"ok": False, "cancelled": True}
        chosen = str(selected[0] if isinstance(selected, (list, tuple)) else selected).strip()
        if kind != "folder":
            hashed = self._format_file_exclusion(chosen)
            if not hashed:
                return {"ok": False, "error": "Не удалось вычислить SHA-256 выбранного файла."}
            chosen = hashed
        self._append_exclusion_entry(chosen)
        public_settings = {k: v for k, v in self.settings.items() if k != "anon_install_token"}
        return {"ok": True, "added": chosen, "settings": public_settings}

    def remove_exclusion(self, path_str: str) -> dict:
        self.settings["exclusions"] = [x for x in self.settings["exclusions"] if x != path_str]
        self._persist_settings()
        public_settings = {k: v for k, v in self.settings.items() if k != "anon_install_token"}
        return {"ok": True, "settings": public_settings}

    def add_exclusion_path(self, raw_target: str, file_path: str = "") -> dict:
        cand = str(raw_target or "").strip()
        fp = str(file_path or "").strip()
        if " -> " in cand:
            cand = cand.split(" -> ")[0].strip()
        if " [Mutex:" in cand:
            cand = cand.split(" [Mutex:")[0].strip()
        cand = re.sub(r"\s*\(PID\s+\d+\)\s*$", "", cand, flags=re.IGNORECASE).strip()

        entry = ""
        for probe in (fp, cand):
            if not probe:
                continue
            p_cand = probe.strip('"')
            if not Path(p_cand).is_file():
                m_exe = re.search(r'([A-Za-z]:\\[^"|<>?*]+\.(?:exe|dll|sys|scr|com))', probe, re.IGNORECASE)
                if m_exe:
                    p_cand = m_exe.group(1)
            hashed = self._format_file_exclusion(p_cand)
            if hashed:
                entry = hashed
                break

        if not entry:
            entry = cand
        if not entry:
            return {"ok": False, "error": "Пустой путь или файл не найден."}
        self._append_exclusion_entry(entry)
        public_settings = {k: v for k, v in self.settings.items() if k != "anon_install_token"}
        return {"ok": True, "added": entry, "settings": public_settings}

    @staticmethod
    def _parse_valid_c2_ips(raw_text: str) -> list[str]:
        valid_ips: list[str] = []
        seen: set[str] = set()
        for ln in raw_text.splitlines():
            tok = ln.strip().split(":")[0].strip()
            if not tok or tok.startswith("#"):
                continue
            try:
                ip_o = ipaddress.ip_address(tok)
                if not (ip_o.is_private or ip_o.is_loopback or ip_o.is_unspecified):
                    ip_s = str(ip_o)
                    if ip_s not in seen:
                        seen.add(ip_s)
                        valid_ips.append(ip_s)
            except ValueError:
                continue
        return valid_ips

    @staticmethod
    def _read_local_c2_ips() -> set[str]:
        c2_path = RULES_DIR / "c2_ips.txt"
        existing: set[str] = set()
        if c2_path.exists():
            for ln in c2_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = ln.strip().split()[0] if ln.strip() else ""
                if s and s[0].isdigit():
                    existing.add(s)
        return existing

    @staticmethod
    def _parse_semver(tag: str) -> tuple[int, ...]:
        nums = re.findall(r"\d+", tag or "")
        return tuple(int(x) for x in nums[:3]) if nums else (0,)

    @staticmethod
    def _verify_manifest_ed25519(man_resp: dict) -> bool:
        try:
            import cloud_endpoints
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            pinned = getattr(cloud_endpoints, "PINNED_ED25519_PUBKEY_B64", "").strip()
            resp_pub = str(man_resp.get("pubkey_ed25519") or "").strip()
            if not pinned:
                if os.environ.get("ANTIRAT_ALLOW_UNPINNED_CLOUD") != "1":
                    return False
                pub_b64 = resp_pub
            else:
                if resp_pub and resp_pub != pinned:
                    return False
                pub_b64 = pinned
            sig_b64 = str(man_resp.get("sig_ed25519") or "")
            payload = man_resp.get("manifest")
            if not pub_b64 or not sig_b64 or not isinstance(payload, dict):
                return False
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            pub.verify(base64.b64decode(sig_b64), canonical)
            return True
        except Exception:
            return False

    def check_intel_updates(self) -> dict:
        cloud_url = self._normalized_cloud_url()
        yar_update = False
        c2_new_count = 0
        app_update = None
        try:
            with httpx.Client(timeout=4.5, verify=create_tls_ssl_context()) as client:
                if cloud_url:
                    try:
                        mr = client.get(f"{cloud_url}/api/v1/intel/manifest.json")
                        if mr.status_code == 200:
                            mdata = mr.json()
                            if mdata.get("ok") and self._verify_manifest_ed25519(mdata):
                                man = mdata["manifest"]
                                local_yar_path = RULES_DIR / "Cloud_Community_RATs.yar"
                                local_yar = (
                                    local_yar_path.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n").strip()
                                    if local_yar_path.exists()
                                    else ""
                                )
                                local_yar_sha = hashlib.sha256(local_yar.encode("utf-8")).hexdigest() if local_yar else ""
                                if man.get("yar_sha256") and man["yar_sha256"] != local_yar_sha:
                                    yar_update = True

                                if man.get("c2_ip_count", 0) > 0:
                                    cr = client.get(f"{cloud_url}/api/v1/intel/custom_c2.txt")
                                    exp_ip_sha = str(man.get("c2_ip_sha256") or "").strip().lower()
                                    ip_body = cr.text if cr.status_code == 200 else ""
                                    if ip_body.strip() and (not exp_ip_sha or hashlib.sha256(ip_body.strip().encode("utf-8")).hexdigest() == exp_ip_sha):
                                        remote_ips = self._parse_valid_c2_ips(ip_body)
                                        existing = self._read_local_c2_ips()
                                        c2_new_count = sum(1 for ip in remote_ips if ip not in existing)

                                app_ver = str(man.get("app_version") or "").strip()
                                app_url = str(man.get("app_url") or "").strip()
                                app_sha = str(man.get("app_sha256") or "").strip().lower()
                                if app_ver and app_url.startswith("https://github.com/Antiratnik/"):
                                    if self._parse_semver(app_ver) > self._parse_semver(APP_VERSION):
                                        upd_obj: dict[str, Any] = {"version": app_ver, "url": app_url}
                                        if len(app_sha) == 64 and all(c in "0123456789abcdef" for c in app_sha):
                                            upd_obj["sha256"] = app_sha
                                        app_update = upd_obj
                    except Exception:
                        pass

                if app_update is None:
                    try:
                        gh = client.get(
                            "https://api.github.com/repos/Antiratnik/Antirat-Toolkit/releases/latest",
                            headers={"Accept": "application/vnd.github+json"},
                        )
                        if gh.status_code == 200:
                            data = gh.json()
                            tag = str(data.get("tag_name") or "").strip()
                            html_url = str(data.get("html_url") or "").strip()
                            if tag and html_url.startswith("https://github.com/Antiratnik/"):
                                if self._parse_semver(tag) > self._parse_semver(APP_VERSION):
                                    app_update = {"version": tag, "url": html_url}
                    except Exception:
                        pass
        except Exception:
            pass
        return {
            "ok": True,
            "has_updates": bool(yar_update or c2_new_count > 0 or app_update is not None),
            "yar_update": yar_update,
            "c2_new_count": c2_new_count,
            "app_update": app_update,
        }

    def open_release_url(self, url: str) -> dict:
        if not isinstance(url, str) or not url.startswith("https://github.com/Antiratnik/"):
            return {"ok": False, "error": "Недопустимая ссылка релиза."}
        webbrowser.open(url)
        return {"ok": True}

    def apply_app_update(self, url: str, expected_sha256: str = "") -> dict:
        if not isinstance(url, str) or not url.startswith("https://github.com/Antiratnik/"):
            return {"ok": False, "error": "Недопустимая ссылка релиза."}
        exp_sha = str(expected_sha256 or "").strip().lower()
        is_valid_sha = len(exp_sha) == 64 and all(c in "0123456789abcdef" for c in exp_sha)
        if not is_valid_sha or not url.lower().endswith(".exe"):
            webbrowser.open(url)
            return {"ok": True, "opened_browser": True}

        upd_dir = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "AntiRAT"
        try:
            upd_dir.mkdir(parents=True, exist_ok=True)
            probe_t = upd_dir / f".write_probe_{secrets.token_hex(3)}"
            probe_t.write_bytes(b"1")
            probe_t.unlink(missing_ok=True)
        except OSError:
            upd_dir = Path(os.environ.get("LOCALAPPDATA", r"C:\Users\Default\AppData\Local")) / "AntiRAT" / "Temp"
        try:
            upd_dir.mkdir(parents=True, exist_ok=True)
            upd_exe = upd_dir / "AntiRAT_Update.exe"
            tmp_exe = upd_dir / f"AntiRAT_Update_{secrets.token_hex(4)}.tmp"
            hasher = hashlib.sha256()
            total_bytes = 0
            allowed_hosts = {
                "github.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com",
            }
            with httpx.Client(timeout=90.0, follow_redirects=True, verify=create_tls_ssl_context()) as client:
                with client.stream("GET", url) as resp:
                    final_host = (resp.url.host or "").lower()
                    if resp.status_code != 200 or (final_host not in allowed_hosts and not final_host.endswith(".githubusercontent.com")):
                        return {"ok": False, "error": f"Не удалось скачать установщик (HTTP {resp.status_code})."}
                    with open(tmp_exe, "wb") as out_f:
                        for chunk in resp.iter_bytes(65536):
                            total_bytes += len(chunk)
                            if total_bytes > 256 * 1024 * 1024:
                                raise ValueError("Installer size limit exceeded")
                            hasher.update(chunk)
                            out_f.write(chunk)

            if hasher.hexdigest().lower() != exp_sha:
                try:
                    tmp_exe.unlink(missing_ok=True)
                except Exception:
                    pass
                return {"ok": False, "error": "SHA-256 установщика не совпадает с подписанным манифестом."}

            os.replace(tmp_exe, upd_exe)
            RUNTIME_GUARD.release_all()
            verb = "open" if is_admin() else "runas"
            args = f'--silent --launch-after --dir "{BASE_DIR}"'
            rc = ctypes.windll.shell32.ShellExecuteW(None, verb, str(upd_exe), args, str(upd_dir), 1)
            if int(rc) <= 32:
                return {"ok": False, "error": f"Не удалось запустить установщик (код {rc})."}
            return {"ok": True, "message": "Обновление проверено (SHA-256) и запущено."}
        except Exception as exc:
            return {"ok": False, "error": f"Ошибка автообновления: {exc}"}

    def repair_windows_system(self) -> dict:
        if not ENGINE_EXE.exists():
            return {"ok": False, "error": "Не найден модуль antirat.exe."}
        try:
            si, flags = hidden_startupinfo()
            cmd = [str(ENGINE_EXE), "--repair-system"]
            proc = None
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    startupinfo=si,
                    creationflags=flags,
                    timeout=60,
                )
            except OSError:
                proc = None
            if proc is None or proc.returncode != 0:
                with RUNTIME_GUARD.fallback_engine_cmd(cmd, QUARANTINE_DIR) as alt_cmd:
                    if alt_cmd[0] != cmd[0]:
                        proc = subprocess.run(
                            alt_cmd,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            startupinfo=si,
                            creationflags=flags,
                            timeout=60,
                        )
            if proc is None or proc.returncode != 0:
                return {"ok": False, "error": "Ошибка выполнения модуля восстановления."}
            data = json.loads(proc.stdout.strip() or "{}")
            fixed = int(data.get("fixed_count", 0))
            actions = data.get("actions") or []
            if fixed > 0:
                summary = f"Восстановлено параметров Windows: {fixed} ({', '.join(actions[:4])}{'...' if len(actions) > 4 else ''})."
            else:
                summary = "Системные политики и ассоциации Windows уже в порядке."
            return {"ok": True, "fixed_count": fixed, "actions": actions, "message": summary}
        except Exception:
            return {"ok": False, "error": "Не удалось выполнить восстановление системных политик."}

    def block_c2_endpoint(self, endpoint: str) -> dict:
        if not is_admin():
            return {"ok": False, "error": "Для создания правила Windows Firewall требуются права Администратора."}
        raw = str(endpoint or "").strip()
        if not raw:
            return {"ok": False, "error": "Пустой адрес C2."}
        host = raw
        if "://" in raw:
            parsed = urllib.parse.urlparse(raw)
            host = parsed.hostname or ""
        else:
            host = raw.split("/")[0].split(":")[0].strip()
        if not host:
            return {"ok": False, "error": "Не удалось выделить хост/IP."}

        ips: list[str] = []
        try:
            ip_o = ipaddress.ip_address(host)
            if ip_o.is_private or ip_o.is_loopback or ip_o.is_unspecified:
                return {"ok": False, "error": "Локальные и служебные IP не блокируются."}
            ips = [str(ip_o)]
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, None)
                for inf in infos:
                    cand = inf[4][0]
                    ip_o = ipaddress.ip_address(cand)
                    if not (ip_o.is_private or ip_o.is_loopback or ip_o.is_unspecified):
                        if str(ip_o) not in ips:
                            ips.append(str(ip_o))
            except Exception:
                return {"ok": False, "error": f"Не удалось разрешить IP для {host}."}

        if not ips:
            return {"ok": False, "error": f"Нет публичных IP для блокировки ({host})."}

        sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        netsh = str(sys32 / "netsh.exe")
        si, flags = hidden_startupinfo()
        blocked = []
        for ip in ips[:4]:
            rname = f"AntiRAT_Block_{ip}"
            ok_any = True
            for d in ("out", "in"):
                p = subprocess.run(
                    [netsh, "advfirewall", "firewall", "add", "rule",
                     f"name={rname}_{d}", f"dir={d}", "action=block", f"remoteip={ip}", "enable=yes"],
                    capture_output=True, text=True, startupinfo=si, creationflags=flags, timeout=10,
                )
                if p.returncode != 0:
                    ok_any = False
            if ok_any:
                blocked.append(ip)
        if not blocked:
            return {"ok": False, "error": "Не удалось добавить правило в Windows Firewall."}
        return {"ok": True, "blocked_ips": blocked, "message": f"Трафик заблокирован в Firewall: {', '.join(blocked)}"}

    @staticmethod
    def _anonymize_text(val: str) -> str:
        out = str(val or "")
        for uname in {os.environ.get("USERNAME", ""), Path.home().name}:
            if uname and len(uname) >= 2:
                out = re.sub(re.escape(f"\\Users\\{uname}"), r"\\Users\\<USER>", out, flags=re.IGNORECASE)
                out = re.sub(re.escape(f"/Users/{uname}"), "/Users/<USER>", out, flags=re.IGNORECASE)
        return out

    def export_scan_report(self, findings: list, elapsed_sec: float = 0.0) -> dict:
        if not self._window:
            return {"ok": False, "error": "Окно не инициализировано."}
        res = self._window.create_file_dialog(
            webview.SAVE_DIALOG,
            save_filename="AntiRAT_Report.json",
            file_types=("JSON отчёт (*.json)", "Текстовый отчёт (*.txt)"),
        )
        if not res:
            return {"ok": False, "cancelled": True}
        out_path = Path(res[0] if isinstance(res, (list, tuple)) else res)
        sanitized = []
        for item in (findings or []):
            if not isinstance(item, dict):
                continue
            sanitized.append({
                "title": self._anonymize_text(item.get("title", "")),
                "family": self._anonymize_text(item.get("family", "")),
                "category": item.get("category", ""),
                "severity": item.get("severity", ""),
                "target": self._anonymize_text(item.get("target", "")),
                "reason": self._anonymize_text(item.get("reason", "")),
            })
        payload = {
            "tool": f"AntiRAT v{APP_VERSION}",
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "elapsed_sec": elapsed_sec,
            "db_info": self._count_signatures_info(),
            "findings_count": len(sanitized),
            "findings": sanitized,
        }
        if out_path.suffix.lower() == ".txt":
            lines = [
                f"{payload['tool']} | {payload['timestamp_utc']} | Угроз: {len(sanitized)} | Время: {elapsed_sec}с",
                f"Базы: YARA={payload['db_info']['yara_rules']}, C2 IP={payload['db_info']['c2_ips']}",
                "",
            ]
            for i, f in enumerate(sanitized, 1):
                lines.append(f"[{i}] [{f['severity']}] {f['family']} — {f['target']}")
                lines.append(f"    {f['reason']}")
            out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        else:
            out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"ok": True, "path": str(out_path), "message": f"Обезличенный отчёт сохранён: {out_path.name}"}

    def remediate_bootkit_with_reboot(self, targets: list[str], trigger_reboot: bool = False) -> dict:
        if not is_admin():
            return {"ok": False, "error": "Для лечения буткитов и загрузочной области требуются права Администратора."}
        if not ENGINE_EXE.exists():
            return {"ok": False, "error": "Не найден модуль antirat.exe."}
        tmp_targets = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=False) as tf:
                tf.write("\n".join(str(t) for t in (targets or []) if t))
                tmp_targets = Path(tf.name)
            cmd = [str(ENGINE_EXE), "--clean", "--yes", "--boot-remediate", "--targets-file", str(tmp_targets)]
            if trigger_reboot:
                cmd.append("--reboot")
            si, flags = hidden_startupinfo()
            proc = None
            try:
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                    startupinfo=si, creationflags=flags, timeout=180,
                )
            except OSError:
                proc = None
            if proc is None or proc.returncode != 0:
                with RUNTIME_GUARD.fallback_engine_cmd(cmd, QUARANTINE_DIR) as alt_cmd:
                    if alt_cmd[0] != cmd[0]:
                        proc = subprocess.run(
                            alt_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                            startupinfo=si, creationflags=flags, timeout=180,
                        )
            ok = bool(proc is not None and proc.returncode == 0)
            msg = "Восстановление загрузчика и отложенное удаление драйверов настроены."
            if trigger_reboot and ok:
                msg = "Восстановление настроено. Перезагрузка Windows инициирована (5 сек)..."
            return {"ok": ok, "message": msg if ok else "Не удалось выполнить лечение загрузки."}
        except Exception:
            return {"ok": False, "error": "Ошибка при настройке лечения с перезагрузкой."}
        finally:
            if tmp_targets and tmp_targets.exists():
                try:
                    tmp_targets.unlink()
                except Exception:
                    pass

    def update_databases(self) -> dict:
        if not ENGINE_EXE.exists():
            return {"ok": False, "error": "Не найден модуль antirat.exe."}
        try:
            with RUNTIME_GUARD.writable_rules():
                RULES_DIR.mkdir(parents=True, exist_ok=True)
                si, flags = hidden_startupinfo()
                base_cmd = [str(ENGINE_EXE), "--update-intel"]
                try:
                    proc = subprocess.run(
                        base_cmd,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        startupinfo=si,
                        creationflags=flags,
                        timeout=90,
                    )
                except OSError:
                    proc = None
                if proc is None or proc.returncode != 0:
                    with RUNTIME_GUARD.fallback_engine_cmd(base_cmd, QUARANTINE_DIR) as alt_cmd:
                        if alt_cmd[0] != base_cmd[0]:
                            proc = subprocess.run(
                                alt_cmd,
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                startupinfo=si,
                                creationflags=flags,
                                timeout=90,
                            )

                cloud_synced = False
                cloud_url = self._normalized_cloud_url()
                if cloud_url:
                    try:
                        with httpx.Client(timeout=10.0, verify=create_tls_ssl_context()) as client:
                            mr = client.get(f"{cloud_url}/api/v1/intel/manifest.json")
                            mdata = mr.json() if mr.status_code == 200 else {}
                            if not (isinstance(mdata, dict) and mdata.get("ok") and self._verify_manifest_ed25519(mdata)):
                                raise ValueError("Облачный манифест не прошёл проверку подписи Ed25519")
                            man = mdata["manifest"]

                            exp_yar_sha = str(man.get("yar_sha256") or "").strip().lower()
                            if exp_yar_sha:
                                yr = client.get(f"{cloud_url}/api/v1/intel/custom.yar")
                                remote_yar = yr.text.replace("\r\n", "\n").strip()
                                if (
                                    yr.status_code == 200
                                    and len(remote_yar) > 16
                                    and hashlib.sha256(remote_yar.encode("utf-8")).hexdigest() == exp_yar_sha
                                ):
                                    yara.compile(source=remote_yar)
                                    (RULES_DIR / "Cloud_Community_RATs.yar").write_text(remote_yar + "\n", encoding="utf-8")
                                    cloud_synced = True

                            exp_ip_sha = str(man.get("c2_ip_sha256") or "").strip().lower()
                            if exp_ip_sha:
                                cr = client.get(f"{cloud_url}/api/v1/intel/custom_c2.txt")
                                ip_raw = cr.text.replace("\r\n", "\n").strip()
                                if (
                                    cr.status_code == 200
                                    and ip_raw
                                    and hashlib.sha256(ip_raw.encode("utf-8")).hexdigest() == exp_ip_sha
                                ):
                                    valid_ips = self._parse_valid_c2_ips(ip_raw)
                                    if valid_ips:
                                        c2_path = RULES_DIR / "c2_ips.txt"
                                        existing = self._read_local_c2_ips()
                                        new_ips = [ip for ip in valid_ips if ip not in existing]
                                        if new_ips:
                                            with open(c2_path, "a", encoding="utf-8") as cf:
                                                cf.write("\n" + "\n".join(new_ips) + "\n")
                                        cloud_synced = True

                            exp_dom_sha = str(man.get("c2_domain_sha256") or "").strip().lower()
                            if exp_dom_sha:
                                dr = client.get(f"{cloud_url}/api/v1/intel/custom_c2_domains.txt")
                                dom_raw = dr.text.replace("\r\n", "\n").strip()
                                dom_rx = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
                                if (
                                    dr.status_code == 200
                                    and dom_raw
                                    and hashlib.sha256(dom_raw.encode("utf-8")).hexdigest() == exp_dom_sha
                                ):
                                    dom_path = RULES_DIR / "c2_domains.txt"
                                    existing_d = set()
                                    if dom_path.exists():
                                        existing_d = {
                                            ln.strip().lower()
                                            for ln in dom_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                                            if ln.strip() and not ln.strip().startswith("#")
                                        }
                                    new_d = [
                                        ln.strip().lower()
                                        for ln in dom_raw.splitlines()
                                        if dom_rx.match(ln.strip().lower()) and ln.strip().lower() not in existing_d
                                    ]
                                    if new_d:
                                        with open(dom_path, "a", encoding="utf-8") as df:
                                            df.write("\n" + "\n".join(new_d) + "\n")
                                        cloud_synced = True
                    except Exception:
                        pass

            ok = bool((proc is not None and proc.returncode == 0) or cloud_synced)
            return {
                "ok": ok,
                "db_info": self._count_signatures_info(),
                "message": (
                    "Сигнатуры YARA и списки C2 успешно обновлены."
                    if ok
                    else "Не удалось загрузить обновления. Проверьте подключение к сети."
                ),
            }
        except Exception:
            return {"ok": False, "error": "Ошибка при обновлении сигнатурных баз."}

    def restart_as_admin(self) -> dict:
        try:
            if GUI_LAUNCHER_EXE.exists():
                ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", str(GUI_LAUNCHER_EXE), None, str(BASE_DIR), 1
                )
            elif getattr(sys, "frozen", False):
                ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", str(sys.executable), None, str(BASE_DIR), 1
                )
            else:
                pythonw = Path(sys.executable).with_name("pythonw.exe")
                exe = str(pythonw if pythonw.exists() else sys.executable)
                ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", exe, f'"{Path(__file__).resolve()}"', str(BASE_DIR), 1
                )
            if self._window:
                self._window.destroy()
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _write_temp_exclusions(self) -> Path | None:
        excl = self.settings.get("exclusions") or []
        if not excl:
            return None
        fd, p_str = tempfile.mkstemp(suffix=".txt", prefix="antirat_excl_")
        os.close(fd)
        p = Path(p_str)
        p.write_text("\n".join(excl) + "\n", encoding="utf-8")
        return p

    def cancel_scan(self) -> dict:
        self._scan_cancelled = True
        p = self._active_scan_proc
        if p is not None and p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=2)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        return {"ok": True}

    def _run_streaming_engine_cmd(
        self,
        cmd: list[str],
        rep_path: Path,
        deadline_sec: float,
        mode: str = "scan",
    ) -> int:
        si, flags = hidden_startupinfo()

        def _stream(exec_cmd: list[str]) -> int:
            p = subprocess.Popen(
                exec_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                startupinfo=si,
                creationflags=flags,
            )
            self._active_scan_proc = p
            try:
                deadline = time.monotonic() + deadline_sec
                if p.stdout is not None:
                    for line in p.stdout:
                        if self._scan_cancelled:
                            break
                        if time.monotonic() > deadline:
                            p.kill()
                            raise TimeoutError(f"Превышено время ожидания ({int(deadline_sec)} сек)")
                        st_line = line.strip()
                        if st_line.startswith("[PROGRESS] ") and self._window is not None:
                            msg_txt = st_line[11:].strip()
                            pct = 20
                            m_step = re.match(r"^(\d+)/(\d+)\s+", msg_txt)
                            if m_step:
                                cur_s, tot_s = int(m_step.group(1)), max(1, int(m_step.group(2)))
                                if mode == "clean":
                                    pct = min(55, max(8, int((cur_s / tot_s) * 52)))
                                    js_msg = f"Поиск целей для очистки ({msg_txt})..."
                                    js_fn = f"if(window.updateCleanProgress) updateCleanProgress({json.dumps(js_msg)}, {pct});"
                                else:
                                    pct = min(96, int((cur_s / tot_s) * 95))
                                    js_fn = f"if(window.updateScanProgress) updateScanProgress({json.dumps(msg_txt)}, {pct});"
                            else:
                                js_fn = f"if(window.updateScanProgress) updateScanProgress({json.dumps(msg_txt)}, {pct});"
                            try:
                                self._window.evaluate_js(js_fn)
                            except Exception:
                                pass
                        elif st_line.startswith("[CLEAN_PROGRESS] ") and self._window is not None:
                            msg_txt = st_line[17:].strip()
                            pct = 65
                            m_step = re.match(r"^(\d+)/(\d+)\s+", msg_txt)
                            if m_step:
                                cur_s, tot_s = int(m_step.group(1)), max(1, int(m_step.group(2)))
                                pct = min(97, 56 + int((cur_s / tot_s) * 41))
                            try:
                                self._window.evaluate_js(
                                    f"if(window.updateCleanProgress) updateCleanProgress({json.dumps(msg_txt)}, {pct});"
                                )
                            except Exception:
                                pass
                if self._scan_cancelled:
                    if p.poll() is None:
                        p.kill()
                    return -2
                rem_t = max(1.0, deadline - time.monotonic())
                return p.wait(timeout=rem_t)
            finally:
                if self._active_scan_proc is p:
                    self._active_scan_proc = None

        rc = -1
        try:
            rc = _stream(cmd)
        except OSError:
            rc = -1

        if self._scan_cancelled or rc == -2:
            return -2

        if rc != 0 or not rep_path.exists() or rep_path.stat().st_size == 0:
            with RUNTIME_GUARD.fallback_engine_cmd(cmd, QUARANTINE_DIR) as alt_cmd:
                if alt_cmd[0] != cmd[0]:
                    rc2 = _stream(alt_cmd)
                    if self._scan_cancelled or rc2 == -2:
                        return -2
                    return rc2
        return rc

    def _execute_engine_scan(
        self,
        cmd: list[str],
        rep_path: Path,
        deadline_sec: float = 480.0,
    ) -> dict:
        rc = self._run_streaming_engine_cmd(cmd, rep_path, deadline_sec, mode="scan")
        if self._scan_cancelled or rc == -2:
            return {"ok": False, "cancelled": True, "error": "Сканирование отменено."}

        data = {}
        if rep_path.exists():
            raw = rep_path.read_text(encoding="utf-8", errors="replace").strip()
            if raw:
                data = json.loads(raw)

        findings = self._normalize_report_findings(data.get("findings", []))
        return {
            "ok": True,
            "elapsed_sec": round(float(data.get("elapsed_sec", 0.0)), 1),
            "checked_count": int(data.get("checked_count", 0)),
            "findings": findings,
        }

    def _scan_folder_dotnet_ilspy(self, folder: Path, existing_findings: list[dict]) -> tuple[list[dict], int]:
        if not self.settings.get("use_ilspy", True) or resolve_ilspy_cli() is None:
            return [], 0
        import pefile as _pefile

        seen_paths = {
            str(f.get("file_path") or f.get("target") or "").lower()
            for f in existing_findings
            if f.get("file_path") or f.get("target")
        }
        excl_hashes: set[str] = set()
        for ex in self.settings.get("exclusions") or []:
            es = str(ex or "").strip().lower()
            if es.startswith("sha256:"):
                excl_hashes.add(es.split("|", 1)[0][7:].strip())

        extra: list[dict] = []
        inspected = 0
        max_ilspy_files = 8
        for root_dir, _dirs, files in os.walk(folder):
            if self._scan_cancelled or inspected >= max_ilspy_files:
                break
            for fn in files:
                if self._scan_cancelled or inspected >= max_ilspy_files:
                    break
                ext = Path(fn).suffix.lower()
                if ext not in (".exe", ".dll", ".scr"):
                    continue
                fp = Path(root_dir) / fn
                if fp.is_symlink() or str(fp).lower() in seen_paths:
                    continue
                try:
                    sz = fp.stat().st_size
                    if sz < 512 or sz > 8 * 1024 * 1024:
                        continue
                    pe_fast = _pefile.PE(str(fp), fast_load=True)
                    dirs = getattr(pe_fast.OPTIONAL_HEADER, "DATA_DIRECTORY", []) or []
                    is_dotnet = len(dirs) > 14 and dirs[14].Size > 0
                    is_signed = len(dirs) > 4 and dirs[4].Size > 0
                    pe_fast.close()
                    if not is_dotnet or is_signed:
                        continue
                except Exception:
                    continue

                if excl_hashes:
                    try:
                        fh_sha = hashlib.sha256(fp.read_bytes()).hexdigest().lower()
                        if fh_sha in excl_hashes:
                            continue
                    except Exception:
                        pass

                inspected += 1
                if self._window is not None:
                    try:
                        self._window.evaluate_js(
                            f"if(window.updateScanProgress) updateScanProgress({json.dumps(f'ILSpy .NET: {fp.name}')}, 92);"
                        )
                    except Exception:
                        pass

                res = inspect_file_static(fp, RULES_DIR, use_ilspy=True)
                verdict = str(res.get("verdict") or "CLEAN")
                if verdict == "CLEAN":
                    continue

                rat_a = res.get("rat_analysis") or {}
                cfg = rat_a.get("extracted_config") or {}
                ilspy_i = rat_a.get("ilspy") or {}
                fam = str(cfg.get("rat_family") or "MSIL.DotNet.ILSpy")
                is_wl = verdict == "CONFIRMED_WINLOCKER"
                cat = "winlocker_threat" if is_wl else "rat_behavior_fusion"
                parts = ["Выявлено при .NET декомпиляции (ilspycmd)"]
                if ilspy_i.get("indicators"):
                    parts.append(", ".join(ilspy_i["indicators"][:3]))
                if cfg.get("unlock_passwords"):
                    parts.append("Пароль: " + ", ".join(cfg["unlock_passwords"][:3]))
                if cfg.get("c2_endpoints"):
                    parts.append("C2: " + ", ".join(cfg["c2_endpoints"][:2]))
                extra.extend(
                    self._normalize_report_findings(
                        [
                            {
                                "category": cat,
                                "severity": "CRITICAL" if is_wl or res.get("rat_risk_score", 0) >= 85 else "HIGH",
                                "family": fam,
                                "target": str(fp),
                                "file_path": str(fp),
                                "reason": " | ".join(parts),
                            }
                        ]
                    )
                )
        return extra, inspected

    def run_scan(self) -> dict:
        if not ENGINE_EXE.exists():
            return {"ok": False, "error": f"Не найден модуль сканирования: {ENGINE_EXE}"}

        self._scan_cancelled = False
        self._last_scanned_folder = ""
        fd, rep_str = tempfile.mkstemp(suffix=".json", prefix="antirat_scan_")
        os.close(fd)
        rep_path = Path(rep_str)
        excl_path = self._write_temp_exclusions()

        try:
            cmd = [str(ENGINE_EXE), "--scan", "--min-severity", "MEDIUM", "--report", str(rep_path)]
            if self.settings.get("deep_scan", True):
                cmd.append("--deep")
            if not self.settings.get("scan_memory", True):
                cmd.append("--no-mem")
            if self.settings.get("dump_memory", False):
                cmd.append("--dump-mem")
            if excl_path:
                cmd.extend(["--exclusions-file", str(excl_path)])

            res = self._execute_engine_scan(cmd, rep_path, 480.0)
            if not res.get("ok"):
                return res
            if not res.get("findings"):
                self.clear_watchdog_scan()
            else:
                self.set_watchdog_scan(None)
            return res
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        finally:
            self._active_scan_proc = None
            rep_path.unlink(missing_ok=True)
            if excl_path:
                excl_path.unlink(missing_ok=True)

    def scan_custom_folder(self, folder_path: str = "") -> dict:
        if not ENGINE_EXE.exists():
            return {"ok": False, "error": f"Не найден модуль сканирования: {ENGINE_EXE}"}
        chosen = str(folder_path or "").strip()
        if not chosen:
            if not self._window:
                return {"ok": False, "cancelled": True}
            selected = self._window.create_file_dialog(webview.FOLDER_DIALOG, allow_multiple=False)
            if not selected:
                return {"ok": False, "cancelled": True}
            chosen = str(selected[0] if isinstance(selected, (list, tuple)) else selected).strip()

        target_dir = Path(chosen)
        if not target_dir.exists() or not target_dir.is_dir():
            return {"ok": False, "error": "Выбранная папка недоступна."}

        self._scan_cancelled = False
        self._last_scanned_folder = str(target_dir)
        fd, rep_str = tempfile.mkstemp(suffix=".json", prefix="antirat_dir_")
        os.close(fd)
        rep_path = Path(rep_str)
        excl_path = self._write_temp_exclusions()

        try:
            cmd = [str(ENGINE_EXE), "--scan-path", str(target_dir), "--min-severity", "MEDIUM", "--report", str(rep_path)]
            if excl_path:
                cmd.extend(["--exclusions-file", str(excl_path)])

            t0 = time.monotonic()
            res = self._execute_engine_scan(cmd, rep_path, 300.0)
            if not res.get("ok"):
                return res

            ilspy_extra, ilspy_cnt = self._scan_folder_dotnet_ilspy(target_dir, res.get("findings", []))
            if self._scan_cancelled:
                return {"ok": False, "cancelled": True, "error": "Сканирование отменено."}

            if ilspy_extra:
                res["findings"].extend(ilspy_extra)
            res["checked_count"] = int(res.get("checked_count", 0)) + ilspy_cnt
            res["elapsed_sec"] = round(max(float(res.get("elapsed_sec", 0.0)), time.monotonic() - t0), 1)
            res["scanned_folder"] = str(target_dir)
            return res
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        finally:
            self._active_scan_proc = None
            rep_path.unlink(missing_ok=True)
            if excl_path:
                excl_path.unlink(missing_ok=True)

    def clean_selected(self, selected_targets: list[str]) -> dict:
        if not selected_targets:
            return {"ok": False, "error": "Выберите хотя бы один объект в списке."}
        if not ENGINE_EXE.exists():
            return {"ok": False, "error": "Не найден модуль нейтрализации."}

        fd_t, targets_str = tempfile.mkstemp(suffix=".txt", prefix="antirat_targets_")
        os.close(fd_t)
        fd_r, rep_str = tempfile.mkstemp(suffix=".json", prefix="antirat_clean_")
        os.close(fd_r)

        targets_path = Path(targets_str)
        rep_path = Path(rep_str)
        excl_path = self._write_temp_exclusions()
        self._scan_cancelled = False

        try:
            targets_path.write_text("\n".join(selected_targets) + "\n", encoding="utf-8")
            cmd = [str(ENGINE_EXE)]
            if self._last_scanned_folder:
                cmd.extend(["--scan-path", self._last_scanned_folder])
            cmd.extend([
                "--clean",
                "--yes",
                "--min-severity",
                "MEDIUM",
                "--targets-file",
                str(targets_path),
                "--report",
                str(rep_path),
            ])
            if not self._last_scanned_folder:
                if self.settings.get("deep_scan", True):
                    cmd.append("--deep")
                if not self.settings.get("scan_memory", True):
                    cmd.append("--no-mem")
            if excl_path:
                cmd.extend(["--exclusions-file", str(excl_path)])

            self._run_streaming_engine_cmd(cmd, rep_path, 360.0, mode="clean")

            rem = []
            if rep_path.exists():
                raw = rep_path.read_text(encoding="utf-8", errors="replace").strip()
                if raw:
                    rem = json.loads(raw).get("remediation", [])

            if self._last_scanned_folder:
                remed_low = {str(r.get("target") or "").lower() for r in rem}
                remaining_files = [
                    t for t in selected_targets
                    if str(t).lower() not in remed_low and Path(t).is_file()
                ]
                for idx_q, fpath_str in enumerate(remaining_files, 1):
                    if self._window is not None:
                        pct = min(98, 70 + int((idx_q / max(1, len(remaining_files))) * 28))
                        try:
                            self._window.evaluate_js(
                                f"if(window.updateCleanProgress) updateCleanProgress({json.dumps('Изоляция .NET объекта: ' + Path(fpath_str).name)}, {pct});"
                            )
                        except Exception:
                            pass
                    qr = self.quarantine_inspected_file(fpath_str, "MSIL.DotNet.ILSpy")
                    rem.append({
                        "target": fpath_str,
                        "family": "MSIL.DotNet.ILSpy",
                        "success": bool(qr.get("ok")),
                        "detail": qr.get("message") or qr.get("error") or "",
                    })

            ok_count = sum(1 for r in rem if r.get("success"))
            return {
                "ok": True,
                "remediated_count": ok_count,
                "total_actions": len(rem),
                "details": rem,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        finally:
            self._active_scan_proc = None
            targets_path.unlink(missing_ok=True)
            rep_path.unlink(missing_ok=True)
            if excl_path:
                excl_path.unlink(missing_ok=True)

    def pick_and_inspect_file(self, zip_password: str = "infected") -> dict:
        if not self._window:
            return {"ok": False, "cancelled": True}
        try:
            chosen_path: str | None = None
            if os.name == "nt":
                hwnd = _resolve_window_hwnd(self._window, "AntiRAT v1.2")
                chosen_path = open_native_file_dialog(hwnd)
            else:
                dlg_type = getattr(getattr(webview, "FileDialog", None), "OPEN", 10)
                selected = self._window.create_file_dialog(
                    dlg_type,
                    allow_multiple=False,
                    file_types=("Файлы и архивы (*.exe;*.dll;*.scr;*.zip;*.rar;*.7z;*.bat;*.cmd;*.ps1;*.vbs;*.js;*.hta;*.lnk;*.bin)", "Все файлы (*.*)"),
                )
                if selected:
                    chosen_path = selected[0] if isinstance(selected, (list, tuple)) else str(selected)

            if not chosen_path:
                return {"ok": False, "cancelled": True}
            return self.inspect_path(chosen_path, zip_password)
        except Exception as exc:
            return {"ok": False, "error": f"Не удалось открыть диалог выбора файла: {exc}"}

    def quarantine_inspected_file(self, path_str: str = "", family: str = "") -> dict:
        target_raw = path_str or self._last_inspected_path
        ok_path, target, err_msg = is_safe_local_regular_file(target_raw)
        if not ok_path or target is None:
            return {"ok": False, "error": err_msg}
        win_dir = str(Path(os.environ.get("SystemRoot", r"C:\Windows"))).lower()
        t_low = str(target).lower()
        if t_low.startswith(win_dir + "\\system32\\") or t_low.startswith(win_dir + "\\syswow64\\"):
            return {"ok": False, "error": "Системные файлы Windows защищены от прямого переноса из инспектора."}
        if not ENGINE_EXE.exists():
            return {"ok": False, "error": "Не найден модуль antirat.exe."}
        try:
            si, flags = hidden_startupinfo()
            fam = (family or "StaticInspector.Sample").strip() or "StaticInspector.Sample"
            cmd = [str(ENGINE_EXE), "--quarantine-file", str(target), "--family", fam]
            proc = None
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    startupinfo=si,
                    creationflags=flags,
                    timeout=30,
                )
            except OSError:
                proc = None
            if proc is None or proc.returncode != 0:
                with RUNTIME_GUARD.fallback_engine_cmd(cmd, QUARANTINE_DIR) as alt_cmd:
                    if alt_cmd[0] != cmd[0]:
                        proc = subprocess.run(
                            alt_cmd,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            startupinfo=si,
                            creationflags=flags,
                            timeout=30,
                        )
            if proc is None:
                return {"ok": False, "error": "Не удалось запустить карантин."}
            out = (proc.stdout or "").strip()
            data = json.loads(out) if out.startswith("{") else {}
            ok = bool(data.get("ok", proc.returncode == 0))
            msg = data.get("message") or ("Файл перемещён в карантин." if ok else "Не удалось переместить файл в карантин.")
            return {"ok": ok, "message": msg}
        except Exception as exc:
            return {"ok": False, "error": f"Ошибка карантина: {exc}"}

    def inspect_path(self, path_str: str, zip_password: str = "infected") -> dict:
        ok_path, target, err_msg = is_safe_local_regular_file(path_str)
        if not ok_path or target is None:
            return {"ok": False, "error": err_msg}
        try:
            pw = (zip_password or "infected").strip() or "infected"
            self._last_inspected_path = str(target)
            self._last_dropped_core = b""
            self._last_dropped_name = ""
            self._last_dropped_summary = None
            self._last_zip_pw = pw
            use_ilspy = bool(self.settings.get("use_ilspy", True))
            raw = inspect_file_static(target, RULES_DIR, pw, use_ilspy=use_ilspy)
            if "error" in raw:
                return {"ok": False, "error": raw["error"]}
            return summarize_raw_inspection(raw, target.name, str(target))
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def inspect_dropped_file(self, file_name: str, b64_content: str, zip_password: str = "infected") -> dict:
        try:
            clean_name = Path(str(file_name or "sample.bin")).name
            raw_bytes = base64.b64decode(b64_content)
            if not raw_bytes:
                return {"ok": False, "error": "Передан пустой файл."}
            pw = (zip_password or "infected").strip() or "infected"
            pws = [pw.encode("utf-8"), b"infected", b"111", b"malware"]

            core_bytes, virtual_name, full_sz = unpack_archive_buffer_in_memory(raw_bytes, clean_name, pws)

            use_ilspy = bool(self.settings.get("use_ilspy", True))
            raw_res = inspect_bytes_static(core_bytes, virtual_name, full_sz, RULES_DIR, use_ilspy=use_ilspy)
            summary = summarize_raw_inspection(raw_res, clean_name)

            self._last_inspected_path = ""
            self._last_dropped_core = core_bytes
            self._last_dropped_name = summary["inner_file"] or summary["file_name"]
            self._last_dropped_summary = summary
            self._last_zip_pw = pw
            return summary
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _upload_sample_bundle_to_cloud(
        self,
        raw_sample_bytes: bytes,
        inner_filename: str,
        summary_dict: dict[str, Any],
        source_kind: str,
    ) -> dict:
        base_url = self._normalized_cloud_url()
        if not base_url:
            return {"ok": False, "error": "Облачная отправка не активна в данной сборке."}
        if len(raw_sample_bytes) == 0:
            return {"ok": False, "error": "Невозможно отправить пустой файл."}
        if len(raw_sample_bytes) > 32 * 1024 * 1024:
            return {"ok": False, "error": "Файл слишком велик для отправки (>32 МБ)."}

        zip_bytes = pack_winzip_aes256_in_memory(inner_filename, raw_sample_bytes, b"infected")
        if len(zip_bytes) > 25 * 1024 * 1024:
            return {"ok": False, "error": "Сжатый архив превышает лимит 25 МБ."}

        sample_sha = hashlib.sha256(raw_sample_bytes).hexdigest()
        compact_meta = {
            "file_name": inner_filename,
            "size_mb": round(len(raw_sample_bytes) / (1024 * 1024), 2),
            "verdict": summary_dict.get("verdict", "CLEAN"),
            "family": summary_dict.get("family", ""),
            "die_detects": summary_dict.get("die_detects", [])[:4],
            "yara_hits": summary_dict.get("yara_hits", [])[:6],
            "c2_list": summary_dict.get("c2_list", [])[:8],
            "telegram_tokens": summary_dict.get("telegram_tokens", [])[:5],
            "discord_webhooks": summary_dict.get("discord_webhooks", [])[:4],
        }

        try:
            with httpx.Client(timeout=45.0, verify=create_tls_ssl_context()) as client:
                ch_resp = client.get(f"{base_url}/api/v1/samples/challenge")
                if ch_resp.status_code != 200:
                    return {"ok": False, "error": f"Сервер недоступен (код {ch_resp.status_code})."}
                ch = ch_resp.json()
                nonce = solve_pow_stamp(ch["challenge_id"], int(ch["expires_at"]), int(ch["difficulty"]))

                up_resp = client.post(
                    f"{base_url}/api/v1/samples/submit",
                    data={
                        "challenge_id": ch["challenge_id"],
                        "expires_at": str(ch["expires_at"]),
                        "difficulty": str(ch["difficulty"]),
                        "signature": ch["signature"],
                        "nonce": nonce,
                        "source_kind": source_kind,
                        "original_sha256": sample_sha,
                        "analysis_json": json.dumps(compact_meta, ensure_ascii=False),
                    },
                    files={"archive": (f"{sample_sha[:10]}_pw_infected.zip", zip_bytes, "application/zip")},
                )
                if up_resp.status_code == 200:
                    d = up_resp.json()
                    return {"ok": True, "message": d.get("message", "Образец отправлен.")}
                err_detail = "Отправка отклонена сервером."
                try:
                    err_detail = str(up_resp.json().get("detail", err_detail))
                except Exception:
                    pass
                return {"ok": False, "error": err_detail}
        except Exception:
            return {"ok": False, "error": "Сервер анализа сейчас недоступен. Проверьте подключение к интернету."}

    def submit_last_inspected_file(self) -> dict:
        if self._last_dropped_core and self._last_dropped_summary:
            return self._upload_sample_bundle_to_cloud(
                self._last_dropped_core,
                self._last_dropped_name or "sample.bin",
                self._last_dropped_summary,
                "manual",
            )
        if not self._last_inspected_path:
            return {"ok": False, "error": "Сначала выберите файл для анализа."}
        target = Path(self._last_inspected_path)
        if not target.is_file():
            return {"ok": False, "error": "Исходный файл больше не существует."}
        try:
            pws = [self._last_zip_pw.encode("utf-8"), b"infected", b"111", b"malware"]
            core_bytes, virtual_name, full_sz = load_target_bytes_in_memory(target, pws)
            raw_res = inspect_file_static(target, RULES_DIR, self._last_zip_pw, use_ilspy=False)
            summary = summarize_raw_inspection(raw_res, target.name, str(target))
            inner_name = summary["inner_file"] or summary["file_name"]
            return self._upload_sample_bundle_to_cloud(core_bytes, inner_name, summary, "manual")
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def submit_quarantine_item(self, item_id: str) -> dict:
        if not re.fullmatch(r"[0-9a-fA-F]{8,16}", item_id or ""):
            return {"ok": False, "error": "Некорректный ID объекта карантина."}
        if not QUARANTINE_MANIFEST.exists():
            return {"ok": False, "error": "Манифест карантина не найден."}

        orig_name = f"quarantine_{item_id}.bin"
        for line in QUARANTINE_MANIFEST.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if obj.get("id") == item_id:
                    if obj.get("type") != "file":
                        return {"ok": False, "error": "На анализ отправляются только файлы (не записи реестра)."}
                    orig_p = obj.get("original_path") or ""
                    if orig_p:
                        orig_name = Path(orig_p).name
                    break
            except Exception:
                continue

        qfile = QUARANTINE_DIR / f"{item_id}.quar"
        if not qfile.is_file():
            return {"ok": False, "error": "Контейнер карантина .quar отсутствует на диске."}

        try:
            plain_bytes = decrypt_quarantine_arq2_in_memory(qfile.read_bytes())
            raw_res = inspect_bytes_static(plain_bytes, orig_name, len(plain_bytes), RULES_DIR, use_ilspy=False)
            summary = summarize_raw_inspection(raw_res, orig_name)
            return self._upload_sample_bundle_to_cloud(plain_bytes, orig_name, summary, "quarantine")
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def get_quarantine(self) -> dict:
        items = []
        if QUARANTINE_MANIFEST.exists():
            for line in QUARANTINE_MANIFEST.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    is_file = obj.get("type") == "file"
                    orig = obj.get("original_path") or (
                        f"{obj.get('hive', '')}\\{obj.get('subkey', '')}\\{obj.get('value_name', '')}"
                    )
                    items.append(
                        {
                            "id": obj.get("id", ""),
                            "is_file": is_file,
                            "type": "Файл" if is_file else "Ключ реестра",
                            "family": humanize_family_name(obj.get("family", "")),
                            "target": orig,
                            "timestamp": obj.get("timestamp", "").replace("T", " ").replace("Z", ""),
                        }
                    )
                except Exception:
                    pass
        items.reverse()
        return {"ok": True, "items": items}

    def restore_quarantine_item(self, item_id: str) -> dict:
        if not item_id or not ENGINE_EXE.exists():
            return {"ok": False, "error": "Не удалось выполнить восстановление."}
        try:
            si, flags = hidden_startupinfo()
            proc = subprocess.run(
                [str(ENGINE_EXE), "--restore", item_id],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                startupinfo=si,
                creationflags=flags,
                timeout=30,
            )
            msg = (proc.stdout or proc.stderr or "").strip()
            msg = re.sub(r"^\[[+\-*!]\]\s*", "", msg)
            return {"ok": proc.returncode == 0, "message": msg}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def delete_quarantine_item(self, item_id: str) -> dict:
        if not re.fullmatch(r"[0-9a-fA-F]{8,16}", item_id or ""):
            return {"ok": False, "error": "Некорректный ID объекта карантина."}
        try:
            qfile = QUARANTINE_DIR / f"{item_id}.quar"
            qfile.unlink(missing_ok=True)
            if QUARANTINE_MANIFEST.exists():
                kept = []
                for ln in QUARANTINE_MANIFEST.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = ln.strip()
                    if not s:
                        continue
                    try:
                        if json.loads(s).get("id") == item_id:
                            continue
                    except Exception:
                        pass
                    kept.append(s)
                QUARANTINE_MANIFEST.write_text(("\n".join(kept) + "\n") if kept else "", encoding="utf-8")
            return {"ok": True, "message": "Объект безвозвратно удалён из карантина."}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def clear_quarantine(self) -> dict:
        try:
            if QUARANTINE_DIR.exists():
                for qf in QUARANTINE_DIR.glob("*.quar"):
                    qf.unlink(missing_ok=True)
            if QUARANTINE_MANIFEST.exists():
                QUARANTINE_MANIFEST.write_text("", encoding="utf-8")
            return {"ok": True, "message": "Карантин полностью очищен."}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


from antirat_ui_html import build_html_ui


def main() -> int:
    parser = argparse.ArgumentParser(description="AntiRAT WebView2 Desktop Interface")
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--setup-tools", action="store_true")
    parser.add_argument("--no-uac", action="store_true")
    args = parser.parse_args()

    if os.name == "nt" and not args.smoke_test and not args.setup_tools and not args.no_uac and not is_admin():
        try:
            exe_target = str(Path(sys.executable).resolve())
            params = "--no-uac" if getattr(sys, "frozen", False) else f'"{Path(__file__).resolve()}" --no-uac'
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe_target, params, None, 1)
            if rc > 32:
                return 0
        except Exception:
            pass

    single_mutex_h = None
    wake_event_h = None
    wake_stop = threading.Event()
    if os.name == "nt" and not args.smoke_test and not args.setup_tools:
        k32_si = ctypes.WinDLL("kernel32", use_last_error=True)
        k32_si.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        k32_si.CreateMutexW.restype = wintypes.HANDLE
        k32_si.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        k32_si.CreateEventW.restype = wintypes.HANDLE
        k32_si.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
        k32_si.OpenEventW.restype = wintypes.HANDLE
        k32_si.SetEvent.argtypes = [wintypes.HANDLE]
        k32_si.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32_si.CloseHandle.argtypes = [wintypes.HANDLE]

        single_mutex_h = k32_si.CreateMutexW(None, False, "Local\\AntiRAT_SingleInstance_Mutex_v1")
        if ctypes.get_last_error() == 183:
            ev = k32_si.OpenEventW(0x0002, False, "Local\\AntiRAT_Wakeup_Event_v1")
            if ev:
                k32_si.SetEvent(ev)
                k32_si.CloseHandle(ev)
            if single_mutex_h:
                k32_si.CloseHandle(single_mutex_h)
            return 0
        wake_event_h = k32_si.CreateEventW(None, False, False, "Local\\AntiRAT_Wakeup_Event_v1")

    RUNTIME_GUARD.activate()
    backend = AntiRatBackend()
    if wake_event_h:
        def _wakeup_listener():
            k32_w = ctypes.WinDLL("kernel32")
            k32_w.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            while not wake_stop.is_set():
                if k32_w.WaitForSingleObject(wake_event_h, 500) == 0 and not wake_stop.is_set():
                    backend._tray_ctrl.restore_main_window()
        threading.Thread(target=_wakeup_listener, daemon=True).start()
    if args.setup_tools:
        res = backend.install_external_tools()
        RUNTIME_GUARD.release_all()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1

    if args.smoke_test:
        state = backend.get_app_state()
        q = backend.get_quarantine()
        RUNTIME_GUARD.release_all()
        print(json.dumps({"state": state, "quarantine_items": len(q.get("items", []))}, ensure_ascii=False))
        return 0 if state["engine_ready"] else 1

    win_title = "AntiRAT v1.2"
    window = webview.create_window(
        title=win_title,
        html=build_html_ui(load_icon_data_uri()),
        js_api=backend,
        width=960,
        height=680,
        min_size=(580, 480),
        background_color="#181a1f",
    )
    backend.attach_window(window)

    def _on_dir_tamper(rel_path: str, _action: int) -> None:
        try:
            msg = json.dumps(f"Самозащита: заблокирована попытка изменения файла {rel_path}")
            window.evaluate_js(f"if (typeof showToast === 'function') showToast({msg}, true);")
        except Exception:
            pass

    RUNTIME_GUARD.set_tamper_callback(_on_dir_tamper)

    def on_shown():
        is_dark = backend.settings.get("theme", "dark") != "light"
        threading.Thread(
            target=apply_win32_taskbar_and_window_icon,
            args=(window, win_title, is_dark),
            daemon=True,
        ).start()

    def on_closing():
        if backend.settings.get("watchdog_enabled", False) and not backend._tray_ctrl.force_exit:
            window.hide()
            return False
        wake_stop.set()
        backend._tray_ctrl.stop()
        RUNTIME_GUARD.release_all()
        if wake_event_h:
            try:
                ctypes.WinDLL("kernel32").CloseHandle(wintypes.HANDLE(wake_event_h))
            except Exception:
                pass
        if single_mutex_h:
            try:
                ctypes.WinDLL("kernel32").CloseHandle(wintypes.HANDLE(single_mutex_h))
            except Exception:
                pass
        return True

    window.events.shown += on_shown
    window.events.closing += on_closing
    icon_arg = str(ICON_ICO.resolve()) if ICON_ICO.exists() else None
    webview.start(gui="edgechromium", debug=False, icon=icon_arg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
