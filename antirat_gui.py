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

APP_VERSION = "1.1.0"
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
    decrypt_quarantine_arq2_in_memory,
    download_die_portable,
    get_app_root,
    inspect_bytes_static,
    inspect_file_static,
    load_target_bytes_in_memory,
    pack_winzip_aes256_in_memory,
    resolve_die_cli,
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

DEFAULT_SETTINGS = {
    "scan_memory": True,
    "deep_scan": True,
    "dump_memory": False,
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
    }


class _TrayWatchdogController:
    def __init__(self, backend: "AntiRatBackend"):
        self.backend = backend
        self._stop_ev = threading.Event()
        self._tray_thread: threading.Thread | None = None
        self._scan_thread: threading.Thread | None = None
        self._hwnd = None
        self._nid = None
        self.force_exit = False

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
        if os.name != "nt" or not self._nid:
            return
        try:
            self._nid.uFlags = 0x10
            self._nid.dwInfoFlags = 0x02 if is_warn else 0x01
            self._nid.szInfoTitle = title[:63]
            self._nid.szInfo = text[:255]
            ctypes.windll.shell32.Shell_NotifyIconW(0x01, ctypes.byref(self._nid))
        except Exception:
            pass

    def _run_watchdog_loop(self) -> None:
        while not self._stop_ev.wait(900):
            if not self.backend.settings.get("watchdog_enabled", False):
                continue
            if not ENGINE_EXE.exists():
                continue
            try:
                si, flags = hidden_startupinfo()
                proc = subprocess.run(
                    [str(ENGINE_EXE), "--scan", "--min-severity", "HIGH", "--json"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    startupinfo=si,
                    creationflags=flags,
                    timeout=180,
                )
                txt = proc.stdout or ""
                s_idx = txt.find("{")
                if s_idx != -1:
                    rep = json.loads(txt[s_idx:])
                    findings = rep.get("findings", [])
                    if findings:
                        self.show_balloon(
                            "AntiRAT Watchdog",
                            f"Обнаружено угроз RAT: {len(findings)}. Откройте AntiRAT для обезвреживания.",
                            is_warn=True,
                        )
            except Exception:
                continue

    def _run_tray_loop(self) -> None:
        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32
        kernel32 = ctypes.windll.kernel32
        wm_tray = 0x8001

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [
                ("style", wintypes.UINT),
                ("lpfnWndProc", ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)),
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

        def restore_win():
            if self.backend._window is not None:
                try:
                    self.backend._window.show()
                    self.backend._window.restore()
                except Exception:
                    pass

        def wnd_proc(hwnd, msg, wparam, lparam):
            if msg == wm_tray:
                if lparam == 0x0202:
                    restore_win()
                elif lparam == 0x0205:
                    hmenu = user32.CreatePopupMenu()
                    user32.AppendMenuW(hmenu, 0, 1001, "Открыть AntiRAT")
                    user32.AppendMenuW(hmenu, 0, 1002, "Выход")
                    pt = wintypes.POINT()
                    user32.GetCursorPos(ctypes.byref(pt))
                    user32.SetForegroundWindow(hwnd)
                    cmd = user32.TrackPopupMenu(hmenu, 0x0100, pt.x, pt.y, 0, hwnd, None)
                    user32.DestroyMenu(hmenu)
                    if cmd == 1001:
                        restore_win()
                    elif cmd == 1002:
                        self.force_exit = True
                        self._stop_ev.set()
                        shell32.Shell_NotifyIconW(0x02, ctypes.byref(self._nid))
                        if self.backend._window is not None:
                            try:
                                self.backend._window.destroy()
                            except Exception:
                                pass
                        user32.PostQuitMessage(0)
                return 0
            if msg == 0x0010:
                shell32.Shell_NotifyIconW(0x02, ctypes.byref(self._nid))
                user32.DestroyWindow(hwnd)
                return 0
            if msg == 0x0002:
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        cb = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)(wnd_proc)
        hinst = kernel32.GetModuleHandleW(None)
        cls_name = f"AntiRATTray_{os.getpid()}"
        wc = WNDCLASSW()
        wc.lpfnWndProc = cb
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        user32.RegisterClassW(ctypes.byref(wc))

        hwnd = user32.CreateWindowExW(0, cls_name, cls_name, 0, 0, 0, 0, 0, None, None, hinst, None)
        if not hwnd:
            return
        self._hwnd = hwnd

        hicon = None
        if ICON_ICO.exists():
            hicon = user32.LoadImageW(None, str(ICON_ICO.resolve()), 1, 16, 16, 0x0010)
        if not hicon:
            hicon = user32.LoadIconW(None, 32512)

        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = 0x01 | 0x02 | 0x04
        nid.uCallbackMessage = wm_tray
        nid.hIcon = hicon
        nid.szTip = "AntiRAT Watchdog"
        self._nid = nid
        shell32.Shell_NotifyIconW(0x00, ctypes.byref(nid))

        msg = wintypes.MSG()
        while not self._stop_ev.is_set() and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))


class AntiRatBackend:
    def __init__(self):
        self._window = None
        self._last_inspected_path: str = ""
        self._last_dropped_core: bytes = b""
        self._last_dropped_name: str = ""
        self._last_dropped_summary: dict[str, Any] | None = None
        self._last_zip_pw: str = "infected"
        self.settings = self._load_settings()
        self._tray_ctrl = _TrayWatchdogController(self)
        if self.settings.get("watchdog_enabled", False):
            self._tray_ctrl.start()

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
            with httpx.Client(timeout=4.0) as client:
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
            hwnd = _resolve_window_hwnd(self._window, "AntiRAT v1.1")
            set_win32_titlebar_dark(hwnd, self.settings["theme"] != "light")
        public_settings = {k: v for k, v in self.settings.items() if k != "anon_install_token"}
        return {"ok": True, "settings": public_settings}

    def copy_text(self, text: str) -> dict:
        return {"ok": set_win32_clipboard_text(str(text or ""))}

    def install_external_tools(self) -> dict:
        ok, msg = download_die_portable()
        return {"ok": ok, "message": msg, "die_installed": resolve_die_cli() is not None}

    def add_exclusion_dialog(self, kind: str = "folder") -> dict:
        if not self._window:
            return {"ok": False, "cancelled": True}
        dlg_type = webview.FOLDER_DIALOG if kind == "folder" else webview.OPEN_DIALOG
        selected = self._window.create_file_dialog(dlg_type, allow_multiple=False)
        if not selected:
            return {"ok": False, "cancelled": True}
        chosen = str(selected[0] if isinstance(selected, (list, tuple)) else selected).strip()
        if chosen and chosen not in self.settings["exclusions"]:
            self.settings["exclusions"].append(chosen)
            self._persist_settings()
        public_settings = {k: v for k, v in self.settings.items() if k != "anon_install_token"}
        return {"ok": True, "settings": public_settings}

    def remove_exclusion(self, path_str: str) -> dict:
        self.settings["exclusions"] = [x for x in self.settings["exclusions"] if x != path_str]
        self._persist_settings()
        public_settings = {k: v for k, v in self.settings.items() if k != "anon_install_token"}
        return {"ok": True, "settings": public_settings}

    def add_exclusion_path(self, raw_target: str) -> dict:
        cand = str(raw_target or "").strip()
        if not cand:
            return {"ok": False, "error": "Пустой путь."}
        if " -> " in cand:
            cand = cand.split(" -> ")[0].strip()
        if " [Mutex:" in cand:
            cand = cand.split(" [Mutex:")[0].strip()
        if cand and cand not in self.settings["exclusions"]:
            self.settings["exclusions"].append(cand)
            self._persist_settings()
        public_settings = {k: v for k, v in self.settings.items() if k != "anon_install_token"}
        return {"ok": True, "added": cand, "settings": public_settings}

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
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            pub_b64 = str(man_resp.get("pubkey_ed25519") or "")
            sig_b64 = str(man_resp.get("sig_ed25519") or "")
            payload = man_resp.get("manifest")
            if not pub_b64 or not sig_b64 or not isinstance(payload, dict):
                return False
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            pub.verify(base64.b64decode(sig_b64), canonical)
            return True
        except ImportError:
            return True
        except Exception:
            return False

    def check_intel_updates(self) -> dict:
        cloud_url = self._normalized_cloud_url()
        yar_update = False
        c2_new_count = 0
        app_update = None
        used_manifest = False
        try:
            with httpx.Client(timeout=4.5) as client:
                if cloud_url:
                    try:
                        mr = client.get(f"{cloud_url}/api/v1/intel/manifest.json")
                        if mr.status_code == 200:
                            mdata = mr.json()
                            if mdata.get("ok") and self._verify_manifest_ed25519(mdata):
                                used_manifest = True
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
                                    if cr.status_code == 200 and cr.text.strip():
                                        remote_ips = self._parse_valid_c2_ips(cr.text)
                                        existing = self._read_local_c2_ips()
                                        c2_new_count = sum(1 for ip in remote_ips if ip not in existing)

                                app_ver = str(man.get("app_version") or "").strip()
                                app_url = str(man.get("app_url") or "").strip()
                                if app_ver and app_url.startswith("https://github.com/Antiratnik/"):
                                    if self._parse_semver(app_ver) > self._parse_semver(APP_VERSION):
                                        app_update = {"version": app_ver, "url": app_url}
                    except Exception:
                        pass

                    if not used_manifest:
                        try:
                            yr = client.get(f"{cloud_url}/api/v1/intel/custom.yar")
                            remote_yar = yr.text.replace("\r\n", "\n").strip()
                            if yr.status_code == 200 and len(remote_yar) > 16:
                                yara.compile(source=remote_yar)
                                local_yar_path = RULES_DIR / "Cloud_Community_RATs.yar"
                                local_yar = (
                                    local_yar_path.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n").strip()
                                    if local_yar_path.exists()
                                    else ""
                                )
                                if hashlib.sha256(remote_yar.encode("utf-8")).hexdigest() != hashlib.sha256(local_yar.encode("utf-8")).hexdigest():
                                    yar_update = True
                        except Exception:
                            pass

                        try:
                            cr = client.get(f"{cloud_url}/api/v1/intel/custom_c2.txt")
                            if cr.status_code == 200 and cr.text.strip():
                                remote_ips = self._parse_valid_c2_ips(cr.text)
                                existing = self._read_local_c2_ips()
                                c2_new_count = sum(1 for ip in remote_ips if ip not in existing)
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
            proc = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                startupinfo=si, creationflags=flags, timeout=180,
            )
            ok = (proc.returncode == 0)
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
            RULES_DIR.mkdir(parents=True, exist_ok=True)
            si, flags = hidden_startupinfo()
            proc = subprocess.run(
                [str(ENGINE_EXE), "--update-intel"],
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
                    with httpx.Client(timeout=10.0) as client:
                        yr = client.get(f"{cloud_url}/api/v1/intel/custom.yar")
                        remote_yar = yr.text.replace("\r\n", "\n").strip()
                        if yr.status_code == 200 and len(remote_yar) > 16:
                            yara.compile(source=remote_yar)
                            (RULES_DIR / "Cloud_Community_RATs.yar").write_text(remote_yar + "\n", encoding="utf-8")
                            cloud_synced = True

                        cr = client.get(f"{cloud_url}/api/v1/intel/custom_c2.txt")
                        if cr.status_code == 200 and cr.text.strip():
                            valid_ips = self._parse_valid_c2_ips(cr.text)
                            if valid_ips:
                                c2_path = RULES_DIR / "c2_ips.txt"
                                existing = self._read_local_c2_ips()
                                new_ips = [ip for ip in valid_ips if ip not in existing]
                                if new_ips:
                                    with open(c2_path, "a", encoding="utf-8") as cf:
                                        cf.write("\n" + "\n".join(new_ips) + "\n")
                                cloud_synced = True

                        dr = client.get(f"{cloud_url}/api/v1/intel/custom_c2_domains.txt")
                        if dr.status_code == 200 and dr.text.strip():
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
                                for ln in dr.text.splitlines()
                                if ln.strip() and "." in ln and ln.strip().lower() not in existing_d
                            ]
                            if new_d:
                                with open(dom_path, "a", encoding="utf-8") as df:
                                    df.write("\n" + "\n".join(new_d) + "\n")
                                cloud_synced = True
                except Exception:
                    pass

            ok = (proc.returncode == 0) or cloud_synced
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

    def run_scan(self) -> dict:
        if not ENGINE_EXE.exists():
            return {"ok": False, "error": f"Не найден модуль сканирования: {ENGINE_EXE}"}

        fd, rep_str = tempfile.mkstemp(suffix=".json", prefix="antirat_scan_")
        os.close(fd)
        rep_path = Path(rep_str)
        excl_path = self._write_temp_exclusions()

        try:
            si, flags = hidden_startupinfo()
            cmd = [str(ENGINE_EXE), "--scan", "--min-severity", "MEDIUM", "--report", str(rep_path)]
            if self.settings.get("deep_scan", True):
                cmd.append("--deep")
            if not self.settings.get("scan_memory", True):
                cmd.append("--no-mem")
            if self.settings.get("dump_memory", False):
                cmd.append("--dump-mem")
            if excl_path:
                cmd.extend(["--exclusions-file", str(excl_path)])

            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                startupinfo=si,
                creationflags=flags,
            )
            deadline = time.monotonic() + 480.0
            if proc.stdout is not None:
                for line in proc.stdout:
                    if time.monotonic() > deadline:
                        proc.kill()
                        raise TimeoutError("Превышено время ожидания сканирования (480 сек)")
                    st_line = line.strip()
                    if st_line.startswith("[PROGRESS] ") and self._window is not None:
                        msg_txt = st_line[11:].strip()
                        pct = 20
                        m_step = re.match(r"^(\d+)/(\d+)\s+", msg_txt)
                        if m_step:
                            cur_s, tot_s = int(m_step.group(1)), max(1, int(m_step.group(2)))
                            pct = min(96, int((cur_s / tot_s) * 95))
                        try:
                            self._window.evaluate_js(f"if(window.updateScanProgress) updateScanProgress({json.dumps(msg_txt)}, {pct});")
                        except Exception:
                            pass
            rem_t = max(1.0, deadline - time.monotonic())
            proc.wait(timeout=rem_t)

            data = {}
            if rep_path.exists():
                raw = rep_path.read_text(encoding="utf-8", errors="replace").strip()
                if raw:
                    data = json.loads(raw)

            findings = []
            for idx, item in enumerate(data.get("findings", [])):
                cat_key = item.get("category", "")
                findings.append(
                    {
                        "id": idx,
                        "category": cat_key,
                        "severity": item.get("severity", "HIGH"),
                        "title": HUMAN_CATEGORY_MAP.get(cat_key, "Обнаружена угроза RAT"),
                        "family": humanize_family_name(item.get("family", "")),
                        "target": item.get("target", ""),
                        "reason": item.get("reason", ""),
                    }
                )

            return {
                "ok": True,
                "elapsed_sec": round(float(data.get("elapsed_sec", 0.0)), 1),
                "findings": findings,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        finally:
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

        try:
            targets_path.write_text("\n".join(selected_targets) + "\n", encoding="utf-8")
            si, flags = hidden_startupinfo()
            cmd = [
                str(ENGINE_EXE),
                "--clean",
                "--yes",
                "--min-severity",
                "MEDIUM",
                "--targets-file",
                str(targets_path),
                "--report",
                str(rep_path),
            ]
            if self.settings.get("deep_scan", True):
                cmd.append("--deep")
            if not self.settings.get("scan_memory", True):
                cmd.append("--no-mem")
            if excl_path:
                cmd.extend(["--exclusions-file", str(excl_path)])

            subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                startupinfo=si,
                creationflags=flags,
                timeout=360,
            )

            rem = []
            if rep_path.exists():
                raw = rep_path.read_text(encoding="utf-8", errors="replace").strip()
                if raw:
                    rem = json.loads(raw).get("remediation", [])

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
                hwnd = _resolve_window_hwnd(self._window, "AntiRAT v1.1")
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
            raw = inspect_file_static(target, RULES_DIR, pw)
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

            raw_res = inspect_bytes_static(core_bytes, virtual_name, full_sz, RULES_DIR)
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
            with httpx.Client(timeout=45.0) as client:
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
            raw_res = inspect_file_static(target, RULES_DIR, self._last_zip_pw)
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
            raw_res = inspect_bytes_static(plain_bytes, orig_name, len(plain_bytes), RULES_DIR)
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


def build_html_ui() -> str:
    logo_uri = load_icon_data_uri()
    logo_img_tag = f'<img src="{logo_uri}" alt="AntiRAT" class="brand-logo">' if logo_uri else ""

    return r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AntiRAT v1.1</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #181a1f;
    --surface: #21242b;
    --surface-hover: #282c35;
    --border: #2e323d;
    --scroll-thumb: #393f4d;
    --scroll-thumb-hover: #4b5365;
    --text: #e6e8ec;
    --muted: #9aa0ac;
    --accent: #4c7ef3;
    --accent-hover: #3b6ce0;
    --rat-red: #da4848;
    --safe: #3ba55d;
    --safe-bg: rgba(59, 165, 93, 0.11);
    --safe-border: rgba(59, 165, 93, 0.28);
    --danger: #d95858;
    --danger-bg: rgba(217, 88, 88, 0.11);
    --danger-border: rgba(217, 88, 88, 0.30);
  }

  body.light-theme {
    color-scheme: light;
    --bg: #f3f5f8;
    --surface: #ffffff;
    --surface-hover: #eef1f6;
    --border: #dfe3eb;
    --scroll-thumb: #c5ccd8;
    --scroll-thumb-hover: #aab3c2;
    --text: #1c2026;
    --muted: #646c7a;
    --accent: #3568e4;
    --accent-hover: #2856c8;
    --rat-red: #d13838;
    --safe: #2b8a48;
    --safe-bg: rgba(43, 138, 72, 0.10);
    --safe-border: rgba(43, 138, 72, 0.28);
    --danger: #cc3b3b;
    --danger-bg: rgba(204, 59, 59, 0.08);
    --danger-border: rgba(204, 59, 59, 0.26);
  }

  * {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
    user-select: none;
  }

  ::-webkit-scrollbar {
    width: 10px;
    height: 10px;
  }

  ::-webkit-scrollbar-track {
    background: transparent;
  }

  ::-webkit-scrollbar-thumb {
    background-color: var(--scroll-thumb);
    border-radius: 99px;
    border: 2px solid var(--bg);
  }

  ::-webkit-scrollbar-thumb:hover {
    background-color: var(--scroll-thumb-hover);
  }

  ::-webkit-scrollbar-corner {
    background: transparent;
  }

  body {
    background-color: var(--bg);
    color: var(--text);
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
    font-size: 14px;
    line-height: 1.5;
    height: 100vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    transition: background-color 0.15s, color 0.15s;
  }

  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding: 12px 22px;
    border-bottom: 1px solid var(--border);
    background-color: var(--surface);
    flex-shrink: 0;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-shrink: 0;
  }

  .brand-logo {
    width: 28px;
    height: 28px;
    border-radius: 7px;
  }

  .brand-wordmark {
    font-size: 16.5px;
    font-weight: 800;
    letter-spacing: 0.7px;
    display: flex;
    align-items: center;
    gap: 2px;
  }

  .brand-anti { color: var(--text); }
  .brand-rat { color: var(--rat-red); }

  .brand-ver {
    font-size: 11px;
    font-weight: 600;
    color: var(--muted);
    background-color: var(--bg);
    border: 1px solid var(--border);
    padding: 1.5px 6px;
    border-radius: 5px;
    margin-left: 5px;
    letter-spacing: 0.2px;
  }

  .nav-tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    background-color: var(--bg);
    padding: 4px;
    border-radius: 10px;
    border: 1px solid var(--border);
  }

  .tab-btn {
    background: transparent;
    color: var(--muted);
    border: none;
    padding: 6px 14px;
    border-radius: 7px;
    font-size: 13.5px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background 0.15s, color 0.15s;
  }

  .tab-btn:hover {
    color: var(--text);
  }

  .tab-btn.active {
    background-color: var(--surface);
    color: var(--text);
    box-shadow: 0 1px 3px rgba(0,0,0,0.14);
  }

  .admin-pill {
    font-size: 12px;
    color: var(--muted);
    background: var(--bg);
    border: 1px solid var(--border);
    padding: 6px 12px;
    border-radius: 8px;
    cursor: pointer;
    white-space: nowrap;
    transition: border-color 0.15s, color 0.15s;
  }

  .admin-pill:hover {
    color: var(--text);
    border-color: var(--muted);
  }

  .admin-pill.is-admin {
    color: var(--safe);
    border-color: var(--safe-border);
    cursor: default;
  }

  .scroll-area {
    flex: 1;
    width: 100%;
    overflow-y: auto;
    overflow-x: hidden;
  }

  .content-inner {
    max-width: 820px;
    width: 100%;
    margin: 0 auto;
    padding: 24px 22px 28px;
  }

  .view {
    display: none;
  }
  .view.active {
    display: block;
  }

  .card {
    background-color: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 22px;
    margin-bottom: 16px;
    min-width: 0;
    overflow: hidden;
  }

  .hero-card {
    text-align: center;
    padding: 32px 24px;
    transition: border-color 0.15s, background-color 0.15s;
  }

  .hero-card.drop-active {
    border-color: var(--accent);
    background-color: var(--surface-hover);
  }

  .status-circle {
    width: 54px;
    height: 54px;
    border-radius: 50%;
    margin: 0 auto 15px;
    display: flex;
    align-items: center;
    justify-content: center;
    background-color: rgba(76, 126, 243, 0.12);
    color: var(--accent);
    font-size: 21px;
    font-weight: 600;
  }

  .status-circle.safe {
    background-color: var(--safe-bg);
    color: var(--safe);
  }

  .status-circle.danger {
    background-color: var(--danger-bg);
    color: var(--danger);
  }

  .hero-title {
    font-size: 18.5px;
    font-weight: 600;
    margin-bottom: 8px;
    overflow-wrap: anywhere;
  }

  .hero-sub {
    color: var(--muted);
    max-width: 520px;
    margin: 0 auto 22px;
    font-size: 14px;
    overflow-wrap: anywhere;
  }

  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    border: 1px solid var(--border);
    background-color: var(--surface-hover);
    color: var(--text);
    padding: 9px 20px;
    border-radius: 9px;
    font-size: 14px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background 0.15s, opacity 0.15s, border-color 0.15s;
  }

  .btn:hover:not(:disabled) {
    border-color: var(--muted);
  }

  .btn:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .btn-primary {
    background-color: var(--accent);
    border-color: var(--accent);
    color: #ffffff;
  }

  .btn-primary:hover:not(:disabled) {
    background-color: var(--accent-hover);
    border-color: var(--accent-hover);
  }

  .btn-danger {
    background-color: var(--danger);
    border-color: var(--danger);
    color: #ffffff;
  }

  .btn-sm {
    padding: 6px 13px;
    font-size: 13px;
    border-radius: 7px;
  }

  .progress-wrap {
    display: none;
    max-width: 320px;
    margin: 18px auto 0;
  }

  .progress-wrap.visible {
    display: block;
  }

  .progress-bar {
    height: 5px;
    background-color: var(--bg);
    border-radius: 99px;
    overflow: hidden;
  }

  .progress-bar-fill {
    width: 38%;
    height: 100%;
    background-color: var(--accent);
    border-radius: 99px;
    animation: slide 1.25s infinite ease-in-out;
  }

  @keyframes slide {
    0% { transform: translateX(-100%); }
    100% { transform: translateX(300%); }
  }

  .list-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 14px;
  }

  .list-title {
    font-size: 15px;
    font-weight: 600;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .threat-item {
    display: flex;
    align-items: flex-start;
    gap: 13px;
    padding: 15px 16px;
    background-color: var(--surface);
    border: 1px solid var(--danger-border);
    border-radius: 10px;
    margin-bottom: 10px;
    min-width: 0;
  }

  .threat-item input[type="checkbox"] {
    width: 17px;
    height: 17px;
    margin-top: 3px;
    flex-shrink: 0;
    accent-color: var(--accent);
    cursor: pointer;
  }

  .threat-body {
    flex: 1;
    min-width: 0;
  }

  .threat-top {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 5px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .threat-title {
    font-weight: 600;
    font-size: 14.5px;
    overflow-wrap: anywhere;
  }

  .badge {
    display: inline-block;
    font-size: 12px;
    padding: 2.5px 9px;
    border-radius: 6px;
    font-weight: 500;
    max-width: 100%;
    overflow-wrap: anywhere;
  }

  .badge-danger {
    background-color: var(--danger-bg);
    color: var(--danger);
    border: 1px solid var(--danger-border);
  }

  .badge-safe {
    background-color: var(--safe-bg);
    color: var(--safe);
    border: 1px solid var(--safe-border);
  }

  .verdict-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    padding: 12px 15px;
    border-radius: 9px;
    margin-bottom: 16px;
    font-weight: 600;
    font-size: 14px;
    overflow-wrap: anywhere;
  }

  .verdict-banner.safe {
    background-color: var(--safe-bg);
    border: 1px solid var(--safe-border);
    color: var(--safe);
  }

  .verdict-banner.danger {
    background-color: var(--danger-bg);
    border: 1px solid var(--danger-border);
    color: var(--danger);
  }

  .threat-path {
    font-family: 'Consolas', monospace;
    font-size: 12.5px;
    color: var(--text);
    overflow-wrap: anywhere;
    word-break: break-word;
    margin-bottom: 4px;
    user-select: text;
  }

  .threat-reason {
    font-size: 13px;
    color: var(--muted);
    overflow-wrap: anywhere;
    user-select: text;
  }

  .file-controls {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .pw-group {
    display: inline-flex;
    align-items: center;
    background-color: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0 11px;
    max-width: 100%;
    transition: border-color 0.15s;
  }

  .pw-group:focus-within {
    border-color: var(--accent);
  }

  .pw-prefix {
    font-size: 12.5px;
    color: var(--muted);
    margin-right: 7px;
    white-space: nowrap;
  }

  .pw-input {
    background: transparent;
    border: none;
    color: var(--text);
    padding: 8px 2px;
    font-size: 13.5px;
    font-family: 'Consolas', monospace;
    width: 120px;
    outline: none;
    user-select: text;
  }

  .select-input {
    background-color: var(--bg);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 8px 12px;
    border-radius: 8px;
    font-size: 13.5px;
    outline: none;
  }

  .select-input:focus {
    border-color: var(--accent);
  }

  .kv-row {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 16px;
    padding: 10px 0;
    border-bottom: 1px solid var(--border);
    font-size: 13.5px;
    min-width: 0;
  }

  .kv-row:last-of-type {
    border-bottom: none;
  }

  .kv-label {
    width: 190px;
    color: var(--muted);
    flex-shrink: 0;
  }

  .kv-val {
    flex: 1;
    min-width: 200px;
    overflow-wrap: anywhere;
    word-break: break-word;
    user-select: text;
  }

  details {
    margin-top: 14px;
    background-color: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 14px;
    min-width: 0;
  }

  summary {
    cursor: pointer;
    color: var(--muted);
    font-size: 13px;
    font-weight: 500;
  }

  pre {
    margin-top: 10px;
    font-family: 'Consolas', monospace;
    font-size: 12px;
    color: var(--muted);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
    user-select: text;
  }

  .q-item, .excl-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
    padding: 13px 16px;
    background-color: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 8px;
    min-width: 0;
  }

  .excl-item {
    background-color: var(--bg);
    padding: 10px 14px;
  }

  .q-actions {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }

  .empty-note {
    text-align: center;
    color: var(--muted);
    padding: 28px 20px;
  }

  .notice {
    padding: 12px 16px;
    border-radius: 9px;
    margin-bottom: 16px;
    font-size: 13.5px;
    background-color: var(--safe-bg);
    border: 1px solid var(--safe-border);
    color: var(--safe);
    display: none;
    overflow-wrap: anywhere;
  }
  .notice.error-notice {
    background-color: var(--danger-bg);
    border-color: var(--danger-border);
    color: var(--danger);
  }
  .notice.visible {
    display: block;
  }

  .setting-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 14px 0;
    border-bottom: 1px solid var(--border);
    min-width: 0;
  }

  .setting-row:last-child {
    border-bottom: none;
    padding-bottom: 0;
  }

  .setting-row:first-of-type {
    padding-top: 6px;
  }

  .setting-text {
    flex: 1;
    min-width: 0;
  }

  .setting-title {
    font-weight: 500;
    font-size: 14px;
    margin-bottom: 2px;
    overflow-wrap: anywhere;
  }

  .setting-desc {
    font-size: 12.5px;
    color: var(--muted);
    overflow-wrap: anywhere;
  }

  .switch {
    position: relative;
    display: inline-block;
    width: 42px;
    height: 24px;
    flex-shrink: 0;
  }

  .switch input {
    opacity: 0;
    width: 0;
    height: 0;
  }

  .slider {
    position: absolute;
    cursor: pointer;
    inset: 0;
    background-color: var(--border);
    border-radius: 24px;
    transition: 0.18s;
  }

  .slider:before {
    position: absolute;
    content: "";
    height: 18px;
    width: 18px;
    left: 3px;
    bottom: 3px;
    background-color: #ffffff;
    border-radius: 50%;
    transition: 0.18s;
  }

  .switch input:checked + .slider {
    background-color: var(--accent);
  }

  .switch input:checked + .slider:before {
    transform: translateX(18px);
  }

  .update-banner {
    display: none;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    background-color: var(--surface);
    border: 1px solid var(--accent);
    border-radius: 10px;
    padding: 11px 15px;
    margin-bottom: 16px;
    font-size: 13.5px;
  }

  .update-banner.visible {
    display: flex;
  }

  .update-banner-text {
    display: flex;
    align-items: center;
    gap: 9px;
    flex: 1;
    min-width: 220px;
    color: var(--text);
  }

  .update-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background-color: var(--accent);
    flex-shrink: 0;
  }

  .update-banner-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  @media (max-width: 680px) {
    header {
      justify-content: center;
      padding: 10px 14px;
    }
    .content-inner {
      padding: 16px 14px 24px;
    }
    .card {
      padding: 16px;
    }
    .kv-label {
      width: 100%;
    }
    .kv-val {
      min-width: 100%;
    }
    .setting-row {
      flex-wrap: wrap;
    }
  }
</style>
</head>
<body>

<header>
  <div class="brand">
    """ + logo_img_tag + r"""
    <div class="brand-wordmark">
      <span class="brand-anti">ANTI</span><span class="brand-rat">RAT</span><span class="brand-ver">v1.1</span>
    </div>
  </div>

  <nav class="nav-tabs">
    <button class="tab-btn active" data-tab="scan">Сканирование</button>
    <button class="tab-btn" data-tab="file">Анализ файла</button>
    <button class="tab-btn" data-tab="quarantine">Карантин</button>
    <button class="tab-btn" data-tab="settings">Настройки</button>
  </nav>

  <button id="adminBtn" class="admin-pill">Запустить от администратора</button>
</header>

<div class="scroll-area">
  <main class="content-inner">
    <div id="intelUpdateBanner" class="update-banner">
      <div class="update-banner-text">
        <span class="update-dot"></span>
        <span id="intelUpdateText">Доступно обновление кастомных правил и базы угроз.</span>
      </div>
      <div class="update-banner-actions">
        <button id="appUpdateBtn" class="btn btn-sm" style="display: none;">Скачать релиз</button>
        <button id="intelUpdateNowBtn" class="btn btn-primary btn-sm">Обновить сейчас</button>
        <button id="intelUpdateDismissBtn" class="btn btn-sm" title="Скрыть">Скрыть</button>
      </div>
    </div>

    <section id="view-scan" class="view active">
      <div id="cleanNotice" class="notice"></div>

      <div class="card hero-card">
        <div id="scanIcon" class="status-circle">&#10003;</div>
        <div id="scanTitle" class="hero-title">Проверка системы на RAT</div>
        <div id="scanSub" class="hero-sub">
          Проверяет ОЗУ процессов, скрытые рабочие столы HVNC, системные мьютексы, сетевые соединения и автозагрузку на наличие RAT.
        </div>

        <div style="display:flex; gap:10px; justify-content:center; flex-wrap:wrap;">
          <button id="startScanBtn" class="btn btn-primary">Начать проверку</button>
          <button id="exportReportBtn" class="btn" style="display: none;">Экспорт отчёта</button>
        </div>

        <div id="scanProgress" class="progress-wrap">
          <div class="progress-bar"><div class="progress-bar-fill"></div></div>
        </div>
      </div>

      <div id="findingsWrap" style="display: none;">
        <div class="list-header">
          <div id="findingsCountLabel" class="list-title">Обнаруженные угрозы</div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button id="bootRemediateBtn" class="btn btn-danger btn-sm" style="display: none;">Лечить с перезагрузкой</button>
            <button id="remediateBtn" class="btn btn-danger btn-sm">Обезвредить выбранные</button>
          </div>
        </div>
        <div id="findingsList"></div>
      </div>
    </section>

    <section id="view-file" class="view">
      <div id="fileSubmitNotice" class="notice"></div>

      <div id="fileDropCard" class="card hero-card">
        <div class="hero-title">Статический разбор файла или архива</div>
        <div class="hero-sub">
          Выберите файл или просто перетащите его в окно: анализ выполняется строго в памяти без запуска.
        </div>
        <div class="file-controls">
          <button id="pickFileBtn" class="btn btn-primary">Выбрать файл</button>
          <div class="pw-group">
            <span class="pw-prefix">Пароль архива:</span>
            <input id="zipPwInput" type="text" class="pw-input" value="infected" placeholder="infected" spellcheck="false">
          </div>
        </div>
        <div id="fileProgress" class="progress-wrap">
          <div class="progress-bar"><div class="progress-bar-fill"></div></div>
        </div>
      </div>

      <div id="fileResultCard" class="card" style="display: none;"></div>
    </section>

    <section id="view-quarantine" class="view">
      <div class="list-header">
        <div>
          <div class="list-title">Карантин</div>
          <div class="setting-desc">Изолированные файлы зашифрованы — их можно восстановить, удалить или отправить на анализ</div>
        </div>
        <div class="q-actions">
          <button id="clearQuarBtn" class="btn btn-sm" style="display: none;">Очистить всё</button>
          <button id="refreshQuarBtn" class="btn btn-sm">Обновить</button>
        </div>
      </div>
      <div id="quarantineNotice" class="notice"></div>
      <div id="quarantineList"></div>
    </section>

    <section id="view-settings" class="view">
      <div id="settingsNotice" class="notice"></div>

      <div class="card">
        <div class="list-title" style="margin-bottom: 10px;">Параметры сканирования</div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Сканировать память процессов (ОЗУ)</div>
            <div class="setting-desc">Ищет бесфайловые RAT, инжекты в чужие процессы и патчи AMSI/ETW</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optScanMem" checked>
            <span class="slider"></span>
          </label>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Проверять дроп-директории на диске</div>
            <div class="setting-desc">Дополнительно сканирует исполняемые файлы в AppData, Temp и Public</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optDeepScan" checked>
            <span class="slider"></span>
          </label>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Сохранять дампы памяти при срабатывании</div>
            <div class="setting-desc">Записывает найденные в ОЗУ модули RAT в папку dumps для ручного реверса</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optDumpMem">
            <span class="slider"></span>
          </label>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Тема интерфейса</div>
            <div class="setting-desc">Переключение между тёмным и светлым оформлением</div>
          </div>
          <select id="optTheme" class="select-input">
            <option value="dark">Тёмная</option>
            <option value="light">Светлая</option>
          </select>
        </div>
      </div>

      <div class="card">
        <div class="list-header" style="margin-bottom: 8px;">
          <div class="setting-text">
            <div class="list-title">Исключения</div>
            <div class="setting-desc">Файлы и папки из этого списка пропускаются при сканировании и очистке</div>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button id="addExclFolderBtn" class="btn btn-sm">Добавить папку</button>
            <button id="addExclFileBtn" class="btn btn-sm">Добавить файл</button>
          </div>
        </div>
        <div id="exclusionsList" style="margin-top: 12px;"></div>
      </div>

      <div class="card">
        <div class="list-title" style="margin-bottom: 10px;">Обновления и дополнительные модули</div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Базы сигнатур и C2</div>
            <div id="dbInfoText" class="setting-desc">Загрузка сведений...</div>
          </div>
          <button id="updateDbBtn" class="btn btn-sm">Обновить базы</button>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Анализатор упаковщиков Detect It Easy</div>
            <div id="dieStatusText" class="setting-desc">Определение компилятора и протектора при разборе файлов</div>
          </div>
          <button id="installDieBtn" class="btn btn-sm">Скачать автоматически</button>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Фоновый Watchdog в трее</div>
            <div class="setting-desc">Сворачивать в трей и выполнять тихую проверку каждые 15 минут с уведомлением</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optWatchdog">
            <span class="slider"></span>
          </label>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Анонимная статистика запусков</div>
            <div class="setting-desc">Разрешить учёт в общем количестве пользователей (никакие данные с компьютера не собираются)</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optAnonTelemetry" checked>
            <span class="slider"></span>
          </label>
        </div>
      </div>
    </section>
  </main>
</div>

<script>
  let currentFindings = [];
  let lastElapsedSec = 0;
  let pendingAppReleaseUrl = '';
  let appIsAdmin = false;
  let currentSettings = {
    scan_memory: true,
    deep_scan: true,
    dump_memory: false,
    theme: 'dark',
    anon_telemetry: true,
    watchdog_enabled: false,
    exclusions: []
  };

  function esc(str) {
    const d = document.createElement('div');
    d.textContent = str == null ? '' : String(str);
    return d.innerHTML;
  }

  function showNotice(el, text, isErr = false) {
    el.textContent = text;
    if (isErr) el.classList.add('error-notice');
    else el.classList.remove('error-notice');
    el.classList.add('visible');
  }

  function applyTheme(theme) {
    if (theme === 'light') {
      document.body.classList.add('light-theme');
    } else {
      document.body.classList.remove('light-theme');
    }
  }

  function renderDieStatus(installed) {
    const lbl = document.getElementById('dieStatusText');
    const btn = document.getElementById('installDieBtn');
    if (installed) {
      lbl.textContent = 'Компонент diec.exe установлен и используется при анализе файлов';
      btn.textContent = 'Установлен';
      btn.disabled = true;
    } else {
      lbl.textContent = 'Не установлен — нажмите для автоматической загрузки официальной портативной сборки';
      btn.textContent = 'Скачать автоматически';
      btn.disabled = false;
    }
  }

  function renderSettingsState(st) {
    currentSettings = st || currentSettings;
    document.getElementById('optScanMem').checked = !!currentSettings.scan_memory;
    document.getElementById('optDeepScan').checked = !!currentSettings.deep_scan;
    document.getElementById('optDumpMem').checked = !!currentSettings.dump_memory;
    document.getElementById('optAnonTelemetry').checked = currentSettings.anon_telemetry !== false;
    document.getElementById('optWatchdog').checked = !!currentSettings.watchdog_enabled;
    document.getElementById('optTheme').value = currentSettings.theme === 'light' ? 'light' : 'dark';
    applyTheme(currentSettings.theme);
    renderExclusions();
  }

  function renderDbInfo(info) {
    if (!info) return;
    document.getElementById('dbInfoText').textContent =
      `YARA-правил RAT: ${info.yara_rules} • Индикаторов C2 IP: ${info.c2_ips}`;
  }

  function renderExclusions() {
    const box = document.getElementById('exclusionsList');
    const items = currentSettings.exclusions || [];
    if (items.length === 0) {
      box.innerHTML = '<div class="setting-desc" style="padding: 4px 0;">Список исключений пуст.</div>';
      return;
    }
    box.innerHTML = items.map((p, idx) => `
      <div class="excl-item">
        <div class="threat-path" style="margin:0; flex:1; min-width:180px;">${esc(p)}</div>
        <button class="btn btn-sm excl-remove-btn" data-idx="${idx}">Убрать</button>
      </div>
    `).join('');
  }

  async function pushSettingsChange() {
    currentSettings.scan_memory = document.getElementById('optScanMem').checked;
    currentSettings.deep_scan = document.getElementById('optDeepScan').checked;
    currentSettings.dump_memory = document.getElementById('optDumpMem').checked;
    currentSettings.anon_telemetry = document.getElementById('optAnonTelemetry').checked;
    currentSettings.watchdog_enabled = document.getElementById('optWatchdog').checked;
    currentSettings.theme = document.getElementById('optTheme').value;
    applyTheme(currentSettings.theme);
    await window.pywebview.api.save_settings(currentSettings);
  }

  async function checkIntelUpdates() {
    try {
      const upd = await window.pywebview.api.check_intel_updates();
      const banner = document.getElementById('intelUpdateBanner');
      const txt = document.getElementById('intelUpdateText');
      const appBtn = document.getElementById('appUpdateBtn');
      const nowBtn = document.getElementById('intelUpdateNowBtn');
      if (upd && upd.has_updates) {
        const parts = [];
        if (upd.app_update) {
          parts.push(`новая версия ${upd.app_update.version}`);
          pendingAppReleaseUrl = upd.app_update.url || '';
          appBtn.style.display = pendingAppReleaseUrl ? 'inline-flex' : 'none';
        } else {
          pendingAppReleaseUrl = '';
          appBtn.style.display = 'none';
        }
        if (upd.yar_update) parts.push('кастомные правила YARA');
        if (upd.c2_new_count > 0) parts.push(`+${upd.c2_new_count} C2 IP`);
        nowBtn.style.display = (upd.yar_update || upd.c2_new_count > 0) ? 'inline-flex' : 'none';
        txt.textContent = `Доступно обновление (${parts.join(', ')}).`;
        banner.classList.add('visible');
      } else {
        banner.classList.remove('visible');
      }
    } catch (e) {}
  }

  async function initApp() {
    if (!window.pywebview || !window.pywebview.api) return;
    const st = await window.pywebview.api.get_app_state();
    appIsAdmin = !!st.is_admin;
    const btn = document.getElementById('adminBtn');
    if (appIsAdmin) {
      btn.textContent = 'Права администратора';
      btn.classList.add('is-admin');
    } else {
      btn.textContent = 'Запустить от администратора';
      btn.title = 'Перезапуск с правами администратора для доступа к системным службам и WMI';
    }
    renderSettingsState(st.settings);
    renderDbInfo(st.db_info);
    renderDieStatus(!!st.die_installed);
    window.pywebview.api.ping_anonymous_counter();
    checkIntelUpdates();
  }

  async function startScan() {
    const btn = document.getElementById('startScanBtn');
    const prog = document.getElementById('scanProgress');
    const icon = document.getElementById('scanIcon');
    const title = document.getElementById('scanTitle');
    const sub = document.getElementById('scanSub');
    const wrap = document.getElementById('findingsWrap');
    const notice = document.getElementById('cleanNotice');

    notice.classList.remove('visible');
    btn.disabled = true;
    prog.classList.add('visible');
    const barFill = prog.querySelector('.progress-bar-fill');
    if (barFill) { barFill.style.animation = 'none'; barFill.style.width = '10%'; }
    wrap.style.display = 'none';
    icon.className = 'status-circle';
    icon.innerHTML = '&#8987;';
    title.textContent = 'Идёт сканирование...';
    sub.textContent = 'Подготовка модулей анализа и YARA-правил...';

    const res = await window.pywebview.api.run_scan();
    btn.disabled = false;
    prog.classList.remove('visible');
    if (barFill) { barFill.style.animation = ''; barFill.style.width = ''; }
    btn.textContent = 'Проверить повторно';

    if (!res.ok) {
      icon.className = 'status-circle danger';
      icon.textContent = '!';
      title.textContent = 'Ошибка сканирования';
      sub.textContent = res.error || 'Не удалось получить отчёт от движка.';
      return;
    }

    currentFindings = res.findings || [];
    lastElapsedSec = Number(res.elapsed_sec || 0);
    document.getElementById('exportReportBtn').style.display = 'inline-flex';
    if (currentFindings.length === 0) {
      icon.className = 'status-circle safe';
      icon.innerHTML = '&#10003;';
      title.textContent = 'Угроз не обнаружено';
      sub.textContent = `Активных RAT и следов закрепления в системе не найдено (${res.elapsed_sec} сек).`;
      wrap.style.display = 'none';
    } else {
      icon.className = 'status-circle danger';
      icon.textContent = String(currentFindings.length);
      title.textContent = `Обнаружено угроз: ${currentFindings.length}`;
      sub.textContent = 'Отметьте нужные позиции — процессы будут заморожены и завершены, а файлы перемещены в карантин.';
      renderFindings();
      wrap.style.display = 'block';
    }
  }

  window.updateScanProgress = function(text, pct) {
    const sub = document.getElementById('scanSub');
    const barFill = document.querySelector('#scanProgress .progress-bar-fill');
    if (sub && text) sub.textContent = text;
    if (barFill && typeof pct === 'number') barFill.style.width = Math.max(8, Math.min(98, pct)) + '%';
  };

  function renderFindings() {
    const list = document.getElementById('findingsList');
    document.getElementById('findingsCountLabel').textContent = `Найденные объекты (${currentFindings.length})`;
    const hasBootkit = currentFindings.some(f => f.category === 'bootkit_integrity');
    const bootBtn = document.getElementById('bootRemediateBtn');
    if (bootBtn) bootBtn.style.display = hasBootkit ? 'inline-flex' : 'none';
    list.innerHTML = currentFindings.map((f, idx) => {
      const canBlockC2 = f.category === 'rat_network_c2';
      return `
      <label class="threat-item">
        <input type="checkbox" class="threat-cb" data-idx="${idx}" checked>
        <div class="threat-body">
          <div class="threat-top">
            <span class="threat-title">${esc(f.title)}</span>
            ${f.family ? `<span class="badge badge-danger">${esc(f.family)}</span>` : ''}
            ${canBlockC2 ? `<button type="button" class="btn btn-sm block-c2-btn" data-c2="${esc(f.target)}">Заблокировать C2</button>` : ''}
            <button type="button" class="btn btn-sm add-excl-btn" data-target="${esc(f.target)}">В исключения</button>
          </div>
          <div class="threat-path">${esc(f.target)}</div>
          <div class="threat-reason">${esc(f.reason)}</div>
        </div>
      </label>`;
    }).join('');
  }

  async function cleanSelected() {
    const checked = Array.from(document.querySelectorAll('.threat-cb:checked'))
      .map(cb => currentFindings[Number(cb.dataset.idx)]?.target)
      .filter(Boolean);

    if (checked.length === 0) return;

    const btn = document.getElementById('remediateBtn');
    btn.disabled = true;
    btn.textContent = 'Очистка...';

    const res = await window.pywebview.api.clean_selected(checked);
    btn.disabled = false;
    btn.textContent = 'Обезвредить выбранные';

    const notice = document.getElementById('cleanNotice');
    if (res.ok) {
      showNotice(notice, `Обезврежено объектов: ${res.remediated_count} из ${res.total_actions}. Повторная проверка через 3 сек (контроль watchdog)...`);
      await new Promise(r => setTimeout(r, 3000));
      await startScan();
    } else {
      showNotice(notice, res.error || 'Не удалось выполнить очистку.', true);
    }
  }

  function renderFileInspectionResult(res) {
    const card = document.getElementById('fileResultCard');
    const notice = document.getElementById('fileSubmitNotice');
    card.style.display = 'block';

    if (!res.ok) {
      card.innerHTML = `<div class="verdict-banner danger">Ошибка при разборе файла</div>
                        <div class="threat-reason">${esc(res.error)}</div>`;
      return;
    }

    let bannerClass = 'safe';
    let bannerText = 'Чисто — известных признаков RAT не обнаружено';
    if (res.verdict === 'CONFIRMED_RAT') {
      bannerClass = 'danger';
      bannerText = 'Обнаружен RAT (троян удалённого доступа)';
    } else if (res.verdict === 'SUSPICIOUS_RAT_STAGER') {
      bannerClass = 'danger';
      bannerText = 'Подозрительный загрузчик / стаб RAT';
    }

    const c2Text = (res.c2_list && res.c2_list.length)
      ? res.c2_list.join(', ')
      : 'Не обнаружен';
    const dieText = (res.die_detects && res.die_detects.length)
      ? res.die_detects.join(' • ')
      : '';
    const sigText = (res.yara_hits && res.yara_hits.length) ? res.yara_hits.join(', ') : 'Нет совпадений';
    const hasCfg = res.extracted_config && Object.keys(res.extracted_config).length > 0;

    card.innerHTML = `
      <div class="verdict-banner ${bannerClass}">
        <span>${bannerText}</span>
        <div class="q-actions">
          ${(res.c2_list && res.c2_list.length) ? `<button id="blockFileC2Btn" class="btn btn-danger btn-sm">Заблокировать C2</button>` : ''}
          <button id="copyFileReportBtn" class="btn btn-sm">Копировать сводку</button>
          <button id="sendFileSampleBtn" class="btn btn-sm">Отправить в облако на анализ</button>
        </div>
      </div>
      <div class="kv-row"><div class="kv-label">Файл</div><div class="kv-val">${esc(res.file_name)}</div></div>
      ${res.inner_file ? `<div class="kv-row"><div class="kv-label">Объект в архиве</div><div class="kv-val">${esc(res.inner_file)}</div></div>` : ''}
      <div class="kv-row"><div class="kv-label">Размер</div><div class="kv-val">${res.size_mb} МБ</div></div>
      ${dieText ? `<div class="kv-row"><div class="kv-label">Формат / Упаковщик</div><div class="kv-val">${esc(dieText)}</div></div>` : ''}
      ${res.family ? `<div class="kv-row"><div class="kv-label">Семейство</div><div class="kv-val"><strong>${esc(res.family)}</strong></div></div>` : ''}
      <div class="kv-row"><div class="kv-label">Адрес C2</div><div class="kv-val">${esc(c2Text)}</div></div>
      <details>
        <summary>Техническая сводка и извлечённый конфиг</summary>
        <pre>${esc('SHA-256: ' + res.sha256 + '\nYARA: ' + sigText + (hasCfg ? '\n\nКонфигурация:\n' + JSON.stringify(res.extracted_config, null, 2) : ''))}</pre>
      </details>
    `;

    const copyBtn = document.getElementById('copyFileReportBtn');
    if (copyBtn) {
      copyBtn.addEventListener('click', async () => {
        const lines = [
          `AntiRAT v1.1 — Отчёт анализа файла`,
          `Файл: ${res.inner_file ? res.file_name + ' -> ' + res.inner_file : res.file_name} (${res.size_mb} МБ)`,
          `SHA-256: ${res.sha256}`,
          `Вердикт: ${bannerText}`,
        ];
        if (res.family) lines.push(`Семейство: ${res.family}`);
        if (dieText) lines.push(`Формат: ${dieText}`);
        lines.push(`C2: ${c2Text}`);
        lines.push(`YARA: ${sigText}`);
        const ok = await window.pywebview.api.copy_text(lines.join('\n'));
        if (ok && ok.ok) {
          copyBtn.textContent = 'Скопировано';
          setTimeout(() => { copyBtn.textContent = 'Копировать сводку'; }, 1600);
        }
      });
    }

    const blockC2Btn = document.getElementById('blockFileC2Btn');
    if (blockC2Btn && res.c2_list && res.c2_list.length) {
      blockC2Btn.addEventListener('click', async () => {
        blockC2Btn.disabled = true;
        const msgs = [];
        let anyOk = false;
        for (const ep of res.c2_list.slice(0, 4)) {
          const br = await window.pywebview.api.block_c2_endpoint(ep);
          if (br.ok) anyOk = true;
          msgs.push(br.message || br.error || ep);
        }
        blockC2Btn.textContent = anyOk ? 'Заблокировано' : 'Заблокировать C2';
        if (!anyOk) blockC2Btn.disabled = false;
        showNotice(notice, msgs.join(' | '), !anyOk);
      });
    }

    const sendBtn = document.getElementById('sendFileSampleBtn');
    if (sendBtn) {
      sendBtn.addEventListener('click', async () => {
        sendBtn.disabled = true;
        sendBtn.textContent = 'Отправка...';
        const up = await window.pywebview.api.submit_last_inspected_file();
        if (up.ok) {
          sendBtn.textContent = 'Отправлено';
          showNotice(notice, up.message || 'Образец отправлен в облако.');
        } else {
          sendBtn.disabled = false;
          sendBtn.textContent = 'Отправить в облако на анализ';
          showNotice(notice, up.error || 'Не удалось отправить файл.', true);
        }
      });
    }
  }

  async function pickFile() {
    const btn = document.getElementById('pickFileBtn');
    const prog = document.getElementById('fileProgress');
    const notice = document.getElementById('fileSubmitNotice');
    const pw = document.getElementById('zipPwInput').value;

    notice.classList.remove('visible');
    btn.disabled = true;
    prog.classList.add('visible');

    try {
      const res = await window.pywebview.api.pick_and_inspect_file(pw);
      if (!res || res.cancelled) return;
      renderFileInspectionResult(res);
    } catch (e) {
      showNotice(notice, 'Ошибка при выборе файла для анализа.', true);
    } finally {
      btn.disabled = false;
      prog.classList.remove('visible');
    }
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    const chunk = 0x8000;
    const parts = [];
    for (let i = 0; i < bytes.length; i += chunk) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunk)));
    }
    return btoa(parts.join(''));
  }

  async function handleDroppedFileObject(fileObj) {
    if (!fileObj || !window.pywebview || !window.pywebview.api) return;
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === 'file'));
    document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === 'view-file'));

    const notice = document.getElementById('fileSubmitNotice');
    const btn = document.getElementById('pickFileBtn');
    const prog = document.getElementById('fileProgress');
    notice.classList.remove('visible');

    if (fileObj.size > 36 * 1024 * 1024) {
      showNotice(notice, 'Для файлов крупнее 36 МБ используйте кнопку «Выбрать файл».', true);
      return;
    }

    btn.disabled = true;
    prog.classList.add('visible');
    try {
      const ab = await fileObj.arrayBuffer();
      const b64 = arrayBufferToBase64(ab);
      const pw = document.getElementById('zipPwInput').value;
      const res = await window.pywebview.api.inspect_dropped_file(fileObj.name, b64, pw);
      renderFileInspectionResult(res);
    } catch (e) {
      showNotice(notice, 'Не удалось прочитать перетащенный файл.', true);
    } finally {
      btn.disabled = false;
      prog.classList.remove('visible');
    }
  }

  async function loadQuarantine() {
    const box = document.getElementById('quarantineList');
    const clearBtn = document.getElementById('clearQuarBtn');
    const res = await window.pywebview.api.get_quarantine();
    const items = res.items || [];
    clearBtn.style.display = items.length > 0 ? 'inline-flex' : 'none';
    if (items.length === 0) {
      box.innerHTML = '<div class="card empty-note">Карантин пуст.</div>';
      return;
    }
    box.innerHTML = items.map(it => `
      <div class="q-item">
        <div style="min-width:200px; flex:1;">
          <div class="threat-top">
            <span class="threat-title">${esc(it.type)}</span>
            ${it.family ? `<span class="badge badge-danger">${esc(it.family)}</span>` : ''}
            <span style="color:var(--muted); font-size:12px;">${esc(it.timestamp)}</span>
          </div>
          <div class="threat-path">${esc(it.target)}</div>
        </div>
        <div class="q-actions">
          ${it.is_file ? `<button class="btn btn-sm quar-submit-btn" data-id="${esc(it.id)}">Отправить на анализ</button>` : ''}
          <button class="btn btn-sm quar-restore-btn" data-id="${esc(it.id)}">Восстановить</button>
          <button class="btn btn-sm quar-delete-btn" data-id="${esc(it.id)}">Удалить</button>
        </div>
      </div>
    `).join('');
  }

  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
      const tab = btn.dataset.tab;
      document.getElementById('view-' + tab).classList.add('active');
      if (tab === 'quarantine') loadQuarantine();
    });
  });

  document.getElementById('adminBtn').addEventListener('click', async () => {
    if (!appIsAdmin) await window.pywebview.api.restart_as_admin();
  });

  document.getElementById('startScanBtn').addEventListener('click', startScan);
  document.getElementById('remediateBtn').addEventListener('click', cleanSelected);
  document.getElementById('bootRemediateBtn').addEventListener('click', async () => {
    const checked = Array.from(document.querySelectorAll('.threat-cb:checked'))
      .map(cb => currentFindings[Number(cb.dataset.idx)]?.target)
      .filter(Boolean);
    if (checked.length === 0) return;
    if (!confirm('Подготовить отложенное удаление драйверов/исправление загрузчика и перезагрузить ПК?')) return;
    const btn = document.getElementById('bootRemediateBtn');
    btn.disabled = true;
    btn.textContent = 'Настройка...';
    const res = await window.pywebview.api.remediate_bootkit_with_reboot(checked, true);
    btn.disabled = false;
    btn.textContent = 'Лечить с перезагрузкой';
    showNotice(document.getElementById('cleanNotice'), res.message || res.error || 'Готово.', !res.ok);
  });
  document.getElementById('pickFileBtn').addEventListener('click', pickFile);
  document.getElementById('refreshQuarBtn').addEventListener('click', loadQuarantine);
  document.getElementById('clearQuarBtn').addEventListener('click', async () => {
    const notice = document.getElementById('quarantineNotice');
    const res = await window.pywebview.api.clear_quarantine();
    showNotice(notice, res.message || 'Готово.', !res.ok);
    await loadQuarantine();
  });

  window.addEventListener('dragover', (ev) => {
    ev.preventDefault();
    const dropCard = document.getElementById('fileDropCard');
    if (dropCard) dropCard.classList.add('drop-active');
  });

  window.addEventListener('dragleave', (ev) => {
    if (!ev.relatedTarget) {
      const dropCard = document.getElementById('fileDropCard');
      if (dropCard) dropCard.classList.remove('drop-active');
    }
  });

  window.addEventListener('drop', async (ev) => {
    ev.preventDefault();
    const dropCard = document.getElementById('fileDropCard');
    if (dropCard) dropCard.classList.remove('drop-active');
    if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length > 0) {
      await handleDroppedFileObject(ev.dataTransfer.files[0]);
    }
  });

  ['optScanMem', 'optDeepScan', 'optDumpMem', 'optAnonTelemetry', 'optWatchdog', 'optTheme'].forEach(id => {
    document.getElementById(id).addEventListener('change', pushSettingsChange);
  });

  document.getElementById('exportReportBtn').addEventListener('click', async () => {
    const notice = document.getElementById('cleanNotice');
    const res = await window.pywebview.api.export_scan_report(currentFindings, lastElapsedSec);
    if (res && !res.cancelled) {
      showNotice(notice, res.message || res.error || 'Готово.', !res.ok);
    }
  });

  document.getElementById('findingsList').addEventListener('click', async (ev) => {
    const exclBtn = ev.target.closest('.add-excl-btn');
    if (exclBtn) {
      ev.preventDefault();
      ev.stopPropagation();
      const rawTarget = exclBtn.dataset.target || '';
      exclBtn.disabled = true;
      const er = await window.pywebview.api.add_exclusion_path(rawTarget);
      if (er && er.ok) {
        exclBtn.textContent = 'В исключениях';
        renderSettingsState(er.settings);
        showNotice(document.getElementById('cleanNotice'), `Добавлено в исключения: ${er.added}`);
      } else {
        exclBtn.disabled = false;
      }
      return;
    }
    const bBtn = ev.target.closest('.block-c2-btn');
    if (!bBtn) return;
    ev.preventDefault();
    ev.stopPropagation();
    const rawTarget = bBtn.dataset.c2 || '';
    const ep = rawTarget.includes('->') ? rawTarget.split('->').pop().trim() : rawTarget.replace(/^DNS Cache:\s*/i, '').trim();
    bBtn.disabled = true;
    const br = await window.pywebview.api.block_c2_endpoint(ep);
    bBtn.textContent = br.ok ? 'Заблокировано' : 'Заблокировать C2';
    if (!br.ok) bBtn.disabled = false;
    showNotice(document.getElementById('cleanNotice'), br.message || br.error || 'Готово.', !br.ok);
  });

  document.getElementById('appUpdateBtn').addEventListener('click', async () => {
    if (pendingAppReleaseUrl) {
      await window.pywebview.api.open_release_url(pendingAppReleaseUrl);
    }
  });

  document.getElementById('installDieBtn').addEventListener('click', async () => {
    const btn = document.getElementById('installDieBtn');
    const notice = document.getElementById('settingsNotice');
    btn.disabled = true;
    btn.textContent = 'Загрузка...';
    const res = await window.pywebview.api.install_external_tools();
    renderDieStatus(!!res.die_installed);
    showNotice(notice, res.message || 'Готово.', !res.ok);
  });

  document.getElementById('addExclFolderBtn').addEventListener('click', async () => {
    const res = await window.pywebview.api.add_exclusion_dialog('folder');
    if (res.ok) renderSettingsState(res.settings);
  });

  document.getElementById('addExclFileBtn').addEventListener('click', async () => {
    const res = await window.pywebview.api.add_exclusion_dialog('file');
    if (res.ok) renderSettingsState(res.settings);
  });

  document.getElementById('exclusionsList').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('.excl-remove-btn');
    if (!btn) return;
    const idx = Number(btn.dataset.idx);
    const targetPath = (currentSettings.exclusions || [])[idx];
    if (targetPath) {
      const res = await window.pywebview.api.remove_exclusion(targetPath);
      if (res.ok) renderSettingsState(res.settings);
    }
  });

  document.getElementById('quarantineList').addEventListener('click', async (ev) => {
    const notice = document.getElementById('quarantineNotice');
    const restoreBtn = ev.target.closest('.quar-restore-btn');
    if (restoreBtn) {
      const res = await window.pywebview.api.restore_quarantine_item(restoreBtn.dataset.id);
      showNotice(notice, res.message || (res.ok ? 'Объект восстановлен.' : res.error), !res.ok);
      await loadQuarantine();
      return;
    }

    const deleteBtn = ev.target.closest('.quar-delete-btn');
    if (deleteBtn) {
      const res = await window.pywebview.api.delete_quarantine_item(deleteBtn.dataset.id);
      showNotice(notice, res.message || (res.ok ? 'Объект удалён.' : res.error), !res.ok);
      await loadQuarantine();
      return;
    }

    const submitBtn = ev.target.closest('.quar-submit-btn');
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = 'Отправка...';
      const res = await window.pywebview.api.submit_quarantine_item(submitBtn.dataset.id);
      if (res.ok) {
        submitBtn.textContent = 'Отправлено';
        showNotice(notice, res.message || 'Образец из карантина отправлен на анализ.');
      } else {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Отправить на анализ';
        showNotice(notice, res.error || 'Не удалось отправить образец.', true);
      }
    }
  });

  document.getElementById('updateDbBtn').addEventListener('click', async () => {
    const btn = document.getElementById('updateDbBtn');
    const notice = document.getElementById('settingsNotice');
    btn.disabled = true;
    btn.textContent = 'Обновление...';
    const res = await window.pywebview.api.update_databases();
    btn.disabled = false;
    btn.textContent = 'Обновить базы';
    if (res.db_info) renderDbInfo(res.db_info);
    if (res.ok) document.getElementById('intelUpdateBanner').classList.remove('visible');
    showNotice(notice, res.message || res.error || 'Готово.', !res.ok);
  });

  document.getElementById('intelUpdateNowBtn').addEventListener('click', async () => {
    const btn = document.getElementById('intelUpdateNowBtn');
    const banner = document.getElementById('intelUpdateBanner');
    const txt = document.getElementById('intelUpdateText');
    btn.disabled = true;
    btn.textContent = 'Обновление...';
    const res = await window.pywebview.api.update_databases();
    btn.disabled = false;
    btn.textContent = 'Обновить сейчас';
    if (res.db_info) renderDbInfo(res.db_info);
    if (res.ok) {
      banner.classList.remove('visible');
      showNotice(document.getElementById('cleanNotice'), res.message || 'Базы успешно обновлены.');
    } else {
      txt.textContent = res.error || res.message || 'Не удалось обновить базы.';
    }
  });

  document.getElementById('intelUpdateDismissBtn').addEventListener('click', () => {
    document.getElementById('intelUpdateBanner').classList.remove('visible');
  });

  window.addEventListener('pywebviewready', initApp);
</script>
</body>
</html>
"""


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

    backend = AntiRatBackend()
    if args.setup_tools:
        res = backend.install_external_tools()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1

    if args.smoke_test:
        state = backend.get_app_state()
        q = backend.get_quarantine()
        print(json.dumps({"state": state, "quarantine_items": len(q.get("items", []))}, ensure_ascii=False))
        return 0 if state["engine_ready"] else 1

    win_title = "AntiRAT v1.1"
    window = webview.create_window(
        title=win_title,
        html=build_html_ui(),
        js_api=backend,
        width=960,
        height=680,
        min_size=(580, 480),
        background_color="#181a1f",
    )
    backend.attach_window(window)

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
        backend._tray_ctrl.stop()
        return True

    window.events.shown += on_shown
    window.events.closing += on_closing
    icon_arg = str(ICON_ICO.resolve()) if ICON_ICO.exists() else None
    webview.start(gui="edgechromium", debug=False, icon=icon_arg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
