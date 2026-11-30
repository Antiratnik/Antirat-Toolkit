import argparse
import base64
import hashlib
import io
import json
import math
import os
import re
import secrets
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
import zlib
from pathlib import Path
from typing import Any

import capstone
import dnfile
import pefile
import yara
from Crypto.Cipher import AES, ARC4, DES3
from Crypto.Hash import HMAC, SHA1
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util import Counter

ASYNCRAT_DEFAULT_SALT = bytes.fromhex(
    "BFEB1E56FBCD973BB219022430A57843003D5644D21E62B9D4F180E7E6C33941"
)

TG_TOKEN_RE = re.compile(rb"api\.telegram\.org/bot(\d{8,12}:[A-Za-z0-9_-]{33,40})")
DISCORD_WEBHOOK_RE = re.compile(
    rb"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{15,22}/[A-Za-z0-9_-]{50,80}"
)
SHEETRAT_URL_RE = re.compile(
    rb"sheets\.googleapis\.com/v4/spreadsheets/([A-Za-z0-9_-]{20,64})(?:/values/([^\s\"'\\?]+))?"
)
GCP_SA_EMAIL_RE = re.compile(rb"[a-zA-Z0-9._-]+@[a-zA-Z0-9_-]+\.iam\.gserviceaccount\.com")

AMSI_PATCH_PATTERNS = [
    bytes.fromhex("b857000780488b04244883c408ffe0"),
    bytes.fromhex("b857000780c21800"),
]
AMSI_OBF_PATCH_RE = re.compile(rb"\xb8[\x00-\xff]{2}\x07\x80\x66\xb8[\x00-\xff]{2}\xb0\x57[\xc3\xc2]", re.DOTALL)

X509_RAT_CNS = {
    b"AsyncRAT Server": "AsyncRAT",
    b"Quasar Server": "QuasarRAT",
    b"Pulsar Server": "Pulsar RAT",
    b"VenomRAT": "VenomRAT",
    b"Venom Server": "VenomRAT",
    b"DcRat Server": "DCRat",
    b"DcRat": "DCRat",
    b"Liberix_Server": "Liberium RAT",
    b"PureHVNC": "PureHVNC",
    b"PureCoder": "PureHVNC",
    b"PureRAT Agent": "PureRAT v4.0",
    b"WorldWind": "WorldWind RAT",
    b"Orcus Server": "Orcus RAT",
    b"BoratRat": "BoratRAT",
    b"Kurwa bobr": "WebRAT Salat",
}

MAX_UNPACKED_RAM_BYTES = 64 * 1024 * 1024
MAX_ZIP_ARCHIVE_BYTES = 128 * 1024 * 1024


def get_app_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def resolve_die_cli() -> Path | None:
    env_p = os.environ.get("DIEC_PATH", "").strip()
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    local_cand = get_app_root() / "tools" / "die" / "diec.exe"
    if local_cand.is_file():
        return local_cand
    found = shutil.which("diec") or shutil.which("diec.exe")
    if found:
        return Path(found)
    return None


def create_tls_ssl_context() -> ssl.SSLContext:
    ca_file: str | None = None
    try:
        import certifi
        c_path = certifi.where()
        if c_path and Path(c_path).is_file():
            ca_file = c_path
    except Exception:
        ca_file = None

    ctx = ssl.create_default_context(cafile=ca_file)
    if os.name == "nt" and hasattr(ssl, "enum_certificates"):
        pems: list[str] = []
        for store_name in ("ROOT", "CA"):
            try:
                for cert_der, enc, _ in ssl.enum_certificates(store_name):
                    if enc == "x509_asn":
                        pems.append(ssl.DER_cert_to_PEM_cert(cert_der))
            except Exception:
                continue
        if pems:
            try:
                ctx.load_verify_locations(cadata="\n".join(pems))
            except Exception:
                pass
    return ctx


def _https_fetch_bytes(url: str, timeout: float, max_bytes: int, user_agent: str = "AntiRAT/1.2") -> bytes:
    if not url.startswith("https://"):
        raise ValueError("Разрешены только HTTPS-ссылки")
    ctx = create_tls_ssl_context()
    headers = {"User-Agent": user_agent}
    try:
        import httpx
        out = bytearray()
        with httpx.Client(verify=ctx, timeout=timeout, follow_redirects=True, headers=headers) as client:
            with client.stream("GET", url) as resp:
                if resp.status_code != 200:
                    raise RuntimeError(f"HTTP {resp.status_code}")
                if not str(resp.url).startswith("https://"):
                    raise ValueError("Небезопасный редирект с HTTPS")
                for chunk in resp.iter_bytes(65536):
                    out.extend(chunk)
                    if len(out) > max_bytes:
                        raise ValueError("Превышен допустимый размер загружаемого файла")
        return bytes(out)
    except ImportError:
        pass

    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("Превышен допустимый размер загружаемого файла")
    return data


def download_die_portable(dest_dir: Path | None = None) -> tuple[bool, str]:
    target_root = dest_dir or (get_app_root() / "tools" / "die")
    diec_bin = target_root / "diec.exe"
    if diec_bin.is_file():
        return True, f"Detect It Easy уже установлен ({diec_bin})"

    api_url = "https://api.github.com/repos/horsicq/DIE-engine/releases/latest"
    try:
        rel_raw = _https_fetch_bytes(api_url, timeout=20.0, max_bytes=2 * 1024 * 1024, user_agent="AntiRAT/1.2")
        rel = json.loads(rel_raw.decode("utf-8"))

        dl_url = ""
        assets = rel.get("assets", []) or []
        for pat in (
            r"^die_win64_portable.*\.zip$",
            r"^die_win64_[0-9]+\.[0-9]+.*\.zip$",
        ):
            for asset in assets:
                name = str(asset.get("name", "")).lower()
                if "qt6" in name or "arm64" in name:
                    continue
                if re.match(pat, name):
                    dl_url = str(asset.get("browser_download_url", ""))
                    break
            if dl_url:
                break
        if not dl_url:
            for asset in assets:
                name = str(asset.get("name", "")).lower()
                if "win64" in name and "arm64" not in name and name.endswith(".zip"):
                    dl_url = str(asset.get("browser_download_url", ""))
                    break
        if not dl_url or not dl_url.startswith("https://"):
            return False, "Не найден портативный Windows x64 пакет DIE в релизах GitHub."

        zbytes = _https_fetch_bytes(dl_url, timeout=60.0, max_bytes=96 * 1024 * 1024, user_agent="AntiRAT/1.2")

        target_root.mkdir(parents=True, exist_ok=True)
        resolved_root = target_root.resolve()
        with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
            parts_list = [Path(i.filename).parts for i in zf.infolist() if not i.is_dir() and Path(i.filename).parts]
            strip_top = (
                len(parts_list) > 0
                and all(len(p) > 1 and p[0] == parts_list[0][0] for p in parts_list)
                and not any(p[0].lower() == "diec.exe" for p in parts_list)
            )
            for info in zf.infolist():
                if info.is_dir() or info.file_size > 64 * 1024 * 1024:
                    continue
                rel_parts = Path(info.filename).parts
                if ".." in rel_parts or not rel_parts:
                    continue
                if strip_top and len(rel_parts) > 1:
                    rel_parts = rel_parts[1:]
                out_path = (resolved_root / Path(*rel_parts)).resolve()
                if not str(out_path).startswith(str(resolved_root)):
                    continue
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src_f:
                    out_path.write_bytes(src_f.read(64 * 1024 * 1024))

        if diec_bin.is_file():
            return True, "Detect It Easy успешно загружен и готов к работе."
        found_sub = list(target_root.rglob("diec.exe"))
        if found_sub:
            return True, f"Detect It Easy установлен ({found_sub[0]})."
        return False, "Архив распакован, но diec.exe внутри не обнаружен."
    except Exception as exc:
        return False, f"Ошибка загрузки Detect It Easy: {exc}"


def resolve_ilspy_cli() -> Path | None:
    env_p = os.environ.get("ANTIRAT_ILSPY_PATH", "").strip()
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    local_cand = get_app_root() / "tools" / "ilspy" / "ilspycmd.exe"
    if local_cand.is_file():
        return local_cand
    found = shutil.which("ilspycmd") or shutil.which("ilspycmd.exe")
    if found:
        return Path(found)
    return None


def download_ilspy_portable(dest_dir: Path | None = None) -> tuple[bool, str]:
    target_root = dest_dir or (get_app_root() / "tools" / "ilspy")
    ilspy_bin = target_root / "ilspycmd.exe"
    if ilspy_bin.is_file():
        return True, f"ILSpy CLI уже установлен ({ilspy_bin})"

    idx_url = "https://api.nuget.org/v3-flatcontainer/ilspycmd.win-x64/index.json"
    try:
        meta_raw = _https_fetch_bytes(idx_url, timeout=20.0, max_bytes=2 * 1024 * 1024, user_agent="AntiRAT/1.2")
        meta = json.loads(meta_raw.decode("utf-8"))
        versions = [str(v).strip() for v in (meta.get("versions") or []) if str(v).strip()]
        stable = [v for v in versions if "-" not in v]
        ver = (stable[-1] if stable else (versions[-1] if versions else "")).lower()
        if not ver or not re.fullmatch(r"[0-9a-zA-Z._+-]{1,48}", ver):
            return False, "Не найдена версия ilspycmd.win-x64 в NuGet."

        nupkg_url = f"https://api.nuget.org/v3-flatcontainer/ilspycmd.win-x64/{ver}/ilspycmd.win-x64.{ver}.nupkg"
        zbytes = _https_fetch_bytes(nupkg_url, timeout=60.0, max_bytes=48 * 1024 * 1024, user_agent="AntiRAT/1.2")

        target_root.mkdir(parents=True, exist_ok=True)
        resolved_root = target_root.resolve()
        extracted_ok = False
        with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
            for info in zf.infolist():
                if info.is_dir() or info.file_size <= 0 or info.file_size > 48 * 1024 * 1024:
                    continue
                low_name = info.filename.replace("\\", "/").lower()
                if not low_name.endswith("/ilspycmd.exe") and low_name != "ilspycmd.exe":
                    continue
                raw_bin = zf.read(info)
                if len(raw_bin) < 64 * 1024 or raw_bin[:2] != b"MZ":
                    continue
                tmp_out = resolved_root / "ilspycmd.exe.tmp"
                tmp_out.write_bytes(raw_bin)
                tmp_out.replace(ilspy_bin)
                extracted_ok = True
                break

        if extracted_ok and ilspy_bin.is_file():
            return True, f"ILSpy CLI ({ver}) успешно загружен и готов к работе."
        return False, "Пакет загружен, но ilspycmd.exe внутри не найден."
    except Exception as exc:
        return False, f"Ошибка загрузки ILSpy CLI: {exc}"


_ILSPY_SKIP_URL_HOSTS = (
    "microsoft.com",
    "windows.com",
    "w3.org",
    "schemas.microsoft",
    "purl.org",
    "wikipedia.org",
    "github.com/icsharpcode",
)

_ILSPY_API_HINTS = (
    ("Hook / Keylogger / BlockInput", re.compile(r"\b(?:SetWindowsHookEx|BlockInput|GetAsyncKeyState|CallNextHookEx)\b")),
    ("Critical Process (BSOD)", re.compile(r"\b(?:RtlSetProcessIsCritical|NtSetInformationProcess|ZwShutdownSystem)\b")),
    ("Network C2 Client", re.compile(r"\b(?:TcpClient|WebClient|HttpClient|Socket|IPEndPoint|DownloadString|DownloadData)\b")),
    ("Payload Execution / Assembly Load", re.compile(r"\b(?:Assembly\.Load|CreateProcess|ProcessStartInfo|FromBase64String|VirtualAlloc)\b")),
    ("Crypto Vault / Decryptor", re.compile(r"\b(?:AesManaged|RijndaelManaged|TripleDESCryptoServiceProvider|DeriveBytes)\b")),
    ("Persistence / Winlogon Registry", re.compile(r"\b(?:Registry\.CurrentUser|Registry\.LocalMachine|CurrentVersion\\\\Run|Winlogon)\b", re.IGNORECASE)),
)


def _extract_csharp_preview(cs_code: str, max_chars: int = 6000) -> str:
    if not cs_code:
        return ""
    lines = cs_code.splitlines()
    picked: list[str] = []
    cur_chars = 0
    in_designer_junk = False
    brace_depth = 0
    for ln in lines:
        s = ln.strip()
        if "void InitializeComponent()" in s:
            in_designer_junk = True
            brace_depth = 0
        if in_designer_junk:
            brace_depth += s.count("{") - s.count("}")
            if "}" in s and brace_depth <= 0:
                in_designer_junk = False
            continue
        if not picked and (s.startswith("using ") or s.startswith("[assembly:") or not s):
            continue
        if len(ln) > 280:
            ln = ln[:277] + "..."
        picked.append(ln)
        cur_chars += len(ln) + 1
        if cur_chars >= max_chars:
            break
    if not picked:
        return cs_code[:max_chars]
    out = "\n".join(picked)
    if len(cs_code) > len(out):
        out += "\n// ... (вывод сокращён)"
    return out


def decompile_dotnet_with_ilspy(pe_bytes: bytes, timeout_sec: float = 14.0) -> dict[str, Any]:
    if not pe_bytes or len(pe_bytes) < 256 or pe_bytes[:2] != b"MZ":
        return {}
    if len(pe_bytes) > 16 * 1024 * 1024:
        return {}
    ilspy_exe = resolve_ilspy_cli()
    if ilspy_exe is None:
        return {}

    try:
        with tempfile.TemporaryDirectory(prefix="antirat_ilspy_") as td:
            sample_path = Path(td) / "sample.exe"
            sample_path.write_bytes(pe_bytes)
            flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            si = None
            if os.name == "nt":
                si = subprocess.STARTUPINFO()
                si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            proc = subprocess.run(
                [str(ilspy_exe), str(sample_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                startupinfo=si,
                creationflags=flags,
                timeout=timeout_sec,
            )
            cs_text = (proc.stdout or "").strip()
            if not cs_text or len(cs_text) < 40:
                return {}
    except Exception:
        return {}

    if len(cs_text) > 1024 * 1024:
        cs_text = cs_text[: 1024 * 1024]

    urls: list[str] = []
    for um in re.finditer(r"https?://[^\s'\"<>\\`\x00-\x1f]{8,220}", cs_text, re.IGNORECASE):
        cand = um.group(0).rstrip(").,;'\"\\")
        low_u = cand.lower()
        if any(b in low_u for b in _ILSPY_SKIP_URL_HOSTS):
            continue
        if cand not in urls:
            urls.append(cand)
            if len(urls) >= 12:
                break

    tg_tokens = sorted(set(m.decode("ascii", errors="ignore") for m in TG_TOKEN_RE.findall(cs_text.encode("utf-8", errors="ignore"))))
    webhooks = sorted(set(m.decode("ascii", errors="ignore") for m in DISCORD_WEBHOOK_RE.findall(cs_text.encode("utf-8", errors="ignore"))))

    indicators: list[str] = []
    for label, pat in _ILSPY_API_HINTS:
        if pat.search(cs_text) and label not in indicators:
            indicators.append(label)

    unlock_literals: list[str] = []
    low_cs = cs_text.lower()
    looks_locker = any(
        k in low_cs
        for k in (
            "blockinput",
            "disabletaskmgr",
            "winlogon",
            "setwindowshookex",
            "windows blocked",
            "pc is locked",
            "unlock",
            "разблок",
            "парол",
            "баннер",
        )
    )
    _anti_vm_noise = {
        "microsoft corporation",
        "vmware",
        "virtualbox",
        "vbox",
        "qemu",
        "parallels",
        "innotek",
        "bochs",
        "virtual",
        "hyper-v",
    }
    if looks_locker:
        for pat in (
            r'(?:Text|pass\w*|pwd|code|pin|unlock\w*)\s*(?:==|!=|\.)\s*(?:Equals\s*\(\s*)?"([^"\\]{3,36})"',
            r'"([^"\\]{3,36})"\s*\.\s*Equals\s*\(\s*(?:[^)]*(?:Text|pass\w*|pwd|code|pin|unlock\w*|txt\w*|tb\w*))',
            r'string\s+\w*(?:pass|pwd|code|pin|unlock)\w*\s*=\s*"([^"\\]{3,36})"',
        ):
            for m in re.finditer(pat, cs_text, re.IGNORECASE):
                lit = m.group(1).strip()
                if (
                    len(lit) >= 3
                    and not lit.startswith(("http", "System.", "Microsoft.", "SOFTWARE\\"))
                    and lit.lower() not in _anti_vm_noise
                    and lit not in unlock_literals
                ):
                    unlock_literals.append(lit)
                    if len(unlock_literals) >= 6:
                        break

    return {
        "decompiled_chars": len(cs_text),
        "urls": urls,
        "telegram_tokens": tg_tokens,
        "discord_webhooks": webhooks,
        "indicators": indicators,
        "unlock_literals": unlock_literals,
        "csharp_preview": _extract_csharp_preview(cs_text),
    }


def safe_deflate_decompress(comp_data: bytes, max_bytes: int = MAX_UNPACKED_RAM_BYTES) -> bytes:
    dobj = zlib.decompressobj(-15)
    out = dobj.decompress(comp_data, max_bytes + 1)
    if len(out) > max_bytes or dobj.unconsumed_tail:
        raise ValueError(f"Превышен безопасный лимит распаковки в ОЗУ ({max_bytes // (1024 * 1024)} МБ)")
    return out


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / length
            ent -= p * math.log2(p)
    return round(ent, 3)


def _dpapi_unprotect_bytes(blob: bytes) -> bytes:
    if os.name != "nt" or not blob:
        raise RuntimeError("DPAPI расшифровка поддерживается только на Windows")
    import ctypes
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    in_buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
    in_blob = _DATA_BLOB(len(blob), in_buf)
    out_blob = _DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, None, None, None, 0x01, ctypes.byref(out_blob)
    ):
        raise RuntimeError("Не удалось расшифровать DPAPI-ключ карантина")
    try:
        return bytes(ctypes.string_at(out_blob.pbData, out_blob.cbData))
    finally:
        kernel32.LocalFree(out_blob.pbData)


def decrypt_quarantine_arq2_in_memory(quar_bytes: bytes) -> bytes:
    if len(quar_bytes) >= 8 and quar_bytes[:4] == b"ARQ3":
        blob_len = struct.unpack_from("<I", quar_bytes, 4)[0]
        if blob_len <= 0 or blob_len > 65536 or 8 + blob_len > len(quar_bytes):
            raise ValueError("Повреждён заголовок контейнера карантина ARQ3")
        key = _dpapi_unprotect_bytes(quar_bytes[8 : 8 + blob_len])
        if len(key) != 32:
            raise ValueError("Некорректная длина ключа карантина ARQ3")
        cipher = bytearray(quar_bytes[8 + blob_len :])
        offset = 0
        counter = 0
        n = len(cipher)
        while offset < n:
            ks = hashlib.sha256(key + struct.pack("<Q", counter)).digest()
            chunk = min(32, n - offset)
            for i in range(chunk):
                cipher[offset + i] ^= ks[i]
            offset += chunk
            counter += 1
        return bytes(cipher)

    if len(quar_bytes) >= 36 and quar_bytes[:4] == b"ARQ2":
        key = quar_bytes[4:36]
        cipher = bytearray(quar_bytes[36:])
        offset = 0
        counter = 0
        n = len(cipher)
        while offset < n:
            ks = hashlib.sha256(key + struct.pack("<Q", counter)).digest()
            chunk = min(32, n - offset)
            for i in range(chunk):
                cipher[offset + i] ^= ks[i]
            offset += chunk
            counter += 1
        return bytes(cipher)

    legacy = bytearray(quar_bytes)
    for i in range(len(legacy)):
        legacy[i] ^= 0xA7 ^ ((i * 31) & 0xFF)
    return bytes(legacy)


def pack_winzip_aes256_in_memory(
    inner_filename: str,
    payload_bytes: bytes,
    password: bytes = b"infected",
) -> bytes:
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(inner_filename).name or "sample.bin")[:80]
    fname_bytes = safe_name.encode("utf-8")

    comp_obj = zlib.compressobj(6, zlib.DEFLATED, -15)
    deflated = comp_obj.compress(payload_bytes) + comp_obj.flush()

    salt = secrets.token_bytes(16)
    derived = PBKDF2(password, salt, dkLen=66, count=1000, hmac_hash_module=SHA1)
    aes_key = derived[:32]
    hmac_key = derived[32:64]
    pw_ver = derived[64:66]

    ctr = Counter.new(128, initial_value=1, little_endian=True)
    ciphertext = AES.new(aes_key, AES.MODE_CTR, counter=ctr).encrypt(deflated)
    auth_code = HMAC.new(hmac_key, ciphertext, SHA1).digest()[:10]

    enc_stream = salt + pw_ver + ciphertext + auth_code
    extra_9901 = struct.pack("<HHHHBH", 0x9901, 7, 2, 0x4541, 3, 8)

    local_hdr = struct.pack(
        "<4sHHHHHIIIHH",
        b"PK\x03\x04",
        51,
        0x0001,
        99,
        0,
        0x597C,
        0,
        len(enc_stream),
        len(payload_bytes),
        len(fname_bytes),
        len(extra_9901),
    )
    local_part = local_hdr + fname_bytes + extra_9901 + enc_stream
    cd_offset = len(local_part)

    cd_hdr = struct.pack(
        "<4sHHHHHHIIIHHHHHII",
        b"PK\x01\x02",
        51,
        51,
        0x0001,
        99,
        0,
        0x597C,
        0,
        len(enc_stream),
        len(payload_bytes),
        len(fname_bytes),
        len(extra_9901),
        0,
        0,
        0,
        0,
        0,
    )
    cd_part = cd_hdr + fname_bytes + extra_9901

    eocd = struct.pack(
        "<4sHHHHIIH",
        b"PK\x05\x06",
        0,
        0,
        1,
        1,
        len(cd_part),
        cd_offset,
        0,
    )
    return local_part + cd_part + eocd


def decrypt_winzip_aes_entry_in_memory(zf_raw_bytes: bytes, zinfo: zipfile.ZipInfo, password: bytes) -> bytes | None:
    extra = zinfo.extra
    idx = 0
    aes_strength = 3
    actual_comp = 8
    while idx + 4 <= len(extra):
        header_id, data_sz = struct.unpack_from("<HH", extra, idx)
        if header_id == 0x9901 and data_sz >= 7:
            _, _, aes_strength, actual_comp = struct.unpack_from("<HHBH", extra, idx + 4)
            break
        idx += 4 + data_sz

    salt_lens = {1: 8, 2: 12, 3: 16}
    key_lens = {1: 16, 2: 24, 3: 32}
    salt_len = salt_lens.get(aes_strength, 16)
    key_len = key_lens.get(aes_strength, 32)

    lh_off = zinfo.header_offset
    if lh_off < 0 or lh_off + 30 > len(zf_raw_bytes) or zf_raw_bytes[lh_off : lh_off + 4] != b"PK\x03\x04":
        return None
    fname_len, extra_len = struct.unpack_from("<HH", zf_raw_bytes, lh_off + 26)
    data_start = lh_off + 30 + fname_len + extra_len
    enc_stream = zf_raw_bytes[data_start : data_start + zinfo.compress_size]
    if len(enc_stream) < salt_len + 2 + 10:
        return None

    salt = enc_stream[:salt_len]
    pw_ver = enc_stream[salt_len : salt_len + 2]
    ciphertext = enc_stream[salt_len + 2 : -10]
    auth_code = enc_stream[-10:]

    derived = PBKDF2(password, salt, dkLen=2 * key_len + 2, count=1000, hmac_hash_module=SHA1)
    aes_key = derived[:key_len]
    hmac_key = derived[key_len : 2 * key_len]
    expected_ver = derived[2 * key_len : 2 * key_len + 2]
    if pw_ver != expected_ver:
        return None

    mac = HMAC.new(hmac_key, ciphertext, SHA1).digest()[:10]
    if mac != auth_code:
        return None

    ctr = Counter.new(128, initial_value=1, little_endian=True)
    plain_comp = AES.new(aes_key, AES.MODE_CTR, counter=ctr).decrypt(ciphertext)

    if actual_comp == 0:
        if len(plain_comp) > MAX_UNPACKED_RAM_BYTES:
            raise ValueError("Слишком большой распакованный размер элемента архива")
        return plain_comp
    if actual_comp == 8:
        return safe_deflate_decompress(plain_comp, MAX_UNPACKED_RAM_BYTES)
    return None


def unpack_zip_buffer_in_memory(
    zf_raw: bytes,
    archive_name: str,
    zip_passwords: list[bytes],
) -> tuple[bytes, str, int]:
    if len(zf_raw) > MAX_ZIP_ARCHIVE_BYTES:
        raise RuntimeError("Архив превышает лимит 128 МБ для безопасного разбора в ОЗУ")
    with zipfile.ZipFile(io.BytesIO(zf_raw)) as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if not infos:
            return b"", archive_name, 0
        target_info = max(infos, key=lambda x: x.file_size)
        clean_inner = Path(target_info.filename.replace("\\", "/")).name or "payload.bin"
        if target_info.compress_type == 99:
            for pw in zip_passwords:
                dec = decrypt_winzip_aes_entry_in_memory(zf_raw, target_info, pw)
                if dec is not None:
                    return dec, f"{archive_name}::{clean_inner}", len(dec)
            raise RuntimeError("Не удалось расшифровать архив WinZip AES-256 (неверный пароль)")
        for pw in [None] + zip_passwords:
            try:
                with zf.open(target_info, pwd=pw) as zfp:
                    dec = zfp.read(MAX_UNPACKED_RAM_BYTES + 1)
                if len(dec) > MAX_UNPACKED_RAM_BYTES:
                    raise ValueError("Заблокирована потенциальная Zip-бомба (>64 МБ)")
                return dec, f"{archive_name}::{clean_inner}", len(dec)
            except ValueError as ve:
                raise RuntimeError(str(ve))
            except Exception:
                continue
    raise RuntimeError("Не удалось открыть защищённый паролем архив ZIP")


def _resolve_7z_cli() -> Path | None:
    local_cand = get_app_root() / "tools" / "7z" / "7z.exe"
    if local_cand.is_file():
        return local_cand
    found = shutil.which("7z") or shutil.which("7z.exe")
    if found:
        return Path(found)
    for env_key in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_key, "")
        if base:
            cand = Path(base) / "7-Zip" / "7z.exe"
            if cand.is_file():
                return cand
    return None


def _resolve_unrar_cli() -> Path | None:
    found = shutil.which("unrar") or shutil.which("UnRAR.exe")
    if found:
        return Path(found)
    for env_key in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_key, "")
        if base:
            cand = Path(base) / "WinRAR" / "UnRAR.exe"
            if cand.is_file():
                return cand
    return None


def unpack_rar_or_7z_path_in_memory(
    archive_path: Path,
    archive_display_name: str,
    passwords: list[bytes],
) -> tuple[bytes, str, int]:
    disk_sz = archive_path.stat().st_size
    if disk_sz > MAX_ZIP_ARCHIVE_BYTES:
        raise RuntimeError("Архив превышает лимит 128 МБ для безопасного разбора в ОЗУ")

    pw_strs: list[str] = [""]
    for pw in passwords:
        try:
            s = pw.decode("utf-8", errors="ignore")
            if s and s not in pw_strs:
                pw_strs.append(s)
        except Exception:
            pass
    for extra_pw in ("infected", "123", "1234", "malware"):
        if extra_pw not in pw_strs:
            pw_strs.append(extra_pw)

    pref_exts = {".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk", ".bin"}
    no_win = 0x08000000 if os.name == "nt" else 0

    sevenz = _resolve_7z_cli()
    if sevenz is not None:
        for pw_s in pw_strs:
            proc_l = subprocess.run(
                [str(sevenz), "l", "-slt", "-y", f"-p{pw_s}", str(archive_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=15,
                creationflags=no_win,
            )
            if proc_l.returncode != 0 or "Path =" not in proc_l.stdout:
                continue

            entries: list[tuple[str, int]] = []
            cur_path = ""
            cur_folder = False
            cur_size = 0
            in_items = False
            for raw_line in proc_l.stdout.splitlines():
                line = raw_line.strip()
                if line.startswith("----------"):
                    in_items = True
                    cur_path, cur_folder, cur_size = "", False, 0
                    continue
                if not in_items:
                    continue
                if not line:
                    if cur_path and not cur_folder and cur_size > 0:
                        entries.append((cur_path, cur_size))
                    cur_path, cur_folder, cur_size = "", False, 0
                    continue
                if line.startswith("Path = "):
                    cur_path = line[7:].strip()
                elif line.startswith("Folder = "):
                    cur_folder = line[9:].strip() == "+"
                elif line.startswith("Size = "):
                    try:
                        cur_size = int(line[7:].strip())
                    except ValueError:
                        cur_size = 0
            if cur_path and not cur_folder and cur_size > 0:
                entries.append((cur_path, cur_size))

            if not entries:
                continue

            entries.sort(
                key=lambda item: (
                    1 if Path(item[0].replace("\\", "/")).suffix.lower() in pref_exts else 0,
                    item[1],
                ),
                reverse=True,
            )
            chosen_rel, chosen_sz = entries[0]
            if chosen_sz > MAX_UNPACKED_RAM_BYTES:
                raise RuntimeError("Заблокирована потенциальная архивная бомба (>64 МБ)")

            p_ext = subprocess.Popen(
                [str(sevenz), "x", "-so", "-y", f"-p{pw_s}", str(archive_path), chosen_rel],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=no_win,
            )
            try:
                data = p_ext.stdout.read(MAX_UNPACKED_RAM_BYTES + 1) if p_ext.stdout else b""
                if len(data) > MAX_UNPACKED_RAM_BYTES:
                    p_ext.kill()
                    raise RuntimeError("Заблокирована потенциальная архивная бомба (>64 МБ)")
                p_ext.wait(timeout=20)
            except Exception:
                p_ext.kill()
                raise
            if p_ext.returncode == 0 and data:
                clean_inner = Path(chosen_rel.replace("\\", "/")).name or "payload.bin"
                return data, f"{archive_display_name}::{clean_inner}", len(data)

    unrar = _resolve_unrar_cli()
    if unrar is not None and archive_display_name.lower().endswith(".rar"):
        for pw_s in pw_strs:
            pw_arg = f"-p{pw_s}" if pw_s else "-p-"
            proc_l = subprocess.run(
                [str(unrar), "lb", pw_arg, str(archive_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=15,
                creationflags=no_win,
            )
            names = [ln.strip() for ln in proc_l.stdout.splitlines() if ln.strip()]
            if proc_l.returncode != 0 or not names:
                continue
            names.sort(
                key=lambda nm: (1 if Path(nm.replace("\\", "/")).suffix.lower() in pref_exts else 0, len(nm)),
                reverse=True,
            )
            chosen_rel = names[0]
            p_ext = subprocess.Popen(
                [str(unrar), "p", "-inul", pw_arg, str(archive_path), chosen_rel],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=no_win,
            )
            try:
                data = p_ext.stdout.read(MAX_UNPACKED_RAM_BYTES + 1) if p_ext.stdout else b""
                if len(data) > MAX_UNPACKED_RAM_BYTES:
                    p_ext.kill()
                    raise RuntimeError("Заблокирована потенциальная архивная бомба (>64 МБ)")
                p_ext.wait(timeout=20)
            except Exception:
                p_ext.kill()
                raise
            if p_ext.returncode == 0 and data:
                clean_inner = Path(chosen_rel.replace("\\", "/")).name or "payload.bin"
                return data, f"{archive_display_name}::{clean_inner}", len(data)

    if sevenz is None and unrar is None:
        raise RuntimeError("Для распаковки .rar/.7z в памяти требуется установленный 7-Zip или WinRAR")
    raise RuntimeError("Не удалось распаковать архив .rar/.7z (возможно, неверный пароль)")


def unpack_archive_buffer_in_memory(
    raw_bytes: bytes,
    archive_name: str,
    passwords: list[bytes],
) -> tuple[bytes, str, int]:
    low_name = archive_name.lower()
    if low_name.endswith(".zip") or raw_bytes[:4] == b"PK\x03\x04":
        return unpack_zip_buffer_in_memory(raw_bytes, archive_name, passwords)
    if low_name.endswith((".rar", ".7z")) or raw_bytes[:6] in (b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c"):
        suffix = ".7z" if (low_name.endswith(".7z") or raw_bytes[:6] == b"7z\xbc\xaf\x27\x1c") else ".rar"
        fd, tmp_p = tempfile.mkstemp(prefix="antirat_arc_", suffix=suffix)
        os.close(fd)
        tmp_path = Path(tmp_p)
        try:
            tmp_path.write_bytes(raw_bytes)
            return unpack_rar_or_7z_path_in_memory(tmp_path, archive_name, passwords)
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass
    return raw_bytes, archive_name, len(raw_bytes)


def load_target_bytes_in_memory(filepath: Path, zip_passwords: list[bytes]) -> tuple[bytes, str, int]:
    ext_low = filepath.suffix.lower()
    if ext_low == ".zip":
        zip_disk_sz = filepath.stat().st_size
        if zip_disk_sz > MAX_ZIP_ARCHIVE_BYTES:
            raise RuntimeError("Архив превышает лимит 128 МБ для безопасного разбора в ОЗУ")
        return unpack_zip_buffer_in_memory(filepath.read_bytes(), filepath.name, zip_passwords)

    with filepath.open("rb") as f_magic:
        magic8 = f_magic.read(8)
    if magic8[:4] == b"PK\x03\x04":
        zip_disk_sz = filepath.stat().st_size
        if zip_disk_sz > MAX_ZIP_ARCHIVE_BYTES:
            raise RuntimeError("Архив превышает лимит 128 МБ для безопасного разбора в ОЗУ")
        return unpack_zip_buffer_in_memory(filepath.read_bytes(), filepath.name, zip_passwords)
    if ext_low in (".rar", ".7z") or magic8[:6] in (b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c"):
        return unpack_rar_or_7z_path_in_memory(filepath, filepath.name, zip_passwords)

    file_size = filepath.stat().st_size
    with filepath.open("rb") as f:
        hdr = f.read(4096)
    read_limit = min(file_size, 48 * 1024 * 1024)
    if len(hdr) >= 64 and hdr[:2] == b"MZ":
        try:
            pe_fast = pefile.PE(str(filepath), fast_load=True)
            end_of_pe = max((s.PointerToRawData + s.SizeOfRawData for s in pe_fast.sections), default=0)
            pe_fast.close()
            if 0 < end_of_pe < file_size:
                read_limit = min(end_of_pe + min(file_size - end_of_pe, 65536), 48 * 1024 * 1024)
        except Exception:
            pass
    with filepath.open("rb") as f:
        return f.read(read_limit), str(filepath), file_size


def extract_x509_rat_certificate(raw: bytes) -> dict[str, Any] | None:
    oid_cn = b"\x06\x03\x55\x04\x03"
    pos = 0
    while True:
        idx = raw.find(oid_cn, pos)
        if idx == -1 or idx + 8 > len(raw):
            break
        tag = raw[idx + 5]
        slen = raw[idx + 6]
        if tag in (0x0C, 0x13, 0x16) and 4 <= slen <= 48 and idx + 7 + slen <= len(raw):
            cn_bytes = raw[idx + 7 : idx + 7 + slen]
            if cn_bytes in X509_RAT_CNS:
                fam = X509_RAT_CNS[cn_bytes]
                return {
                    "rat_family": fam,
                    "cipher": "Embedded X.509 Mutual-TLS Server Certificate",
                    "tls_common_name": cn_bytes.decode("ascii", errors="replace"),
                }
            cn_low = cn_bytes.lower()
            if b"liberium" in cn_low or b"liberix" in cn_low:
                return {
                    "rat_family": "Liberium RAT",
                    "cipher": "Embedded X.509 Mutual-TLS Server Certificate",
                    "tls_common_name": cn_bytes.decode("ascii", errors="replace"),
                }
        pos = idx + 1
    return None


def extract_webrat_v2_go_config(pe: pefile.PE, raw: bytes) -> dict[str, Any] | None:
    if pe.FILE_HEADER.Machine != 0x8664:
        return None
    image_base = pe.OPTIONAL_HEADER.ImageBase

    data_sec = next(
        (s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"),
        None,
    )
    if not data_sec:
        return None

    sec_off = data_sec.PointerToRawData
    sec_end = min(len(raw), sec_off + data_sec.SizeOfRawData)

    def read_go_str(slot_file_off: int) -> str | None:
        if slot_file_off < sec_off or slot_file_off + 16 > sec_end:
            return None
        ptr_va, slen = struct.unpack_from("<QQ", raw, slot_file_off)
        if slen == 0:
            return ""
        if slen > 512 or ptr_va < image_base:
            return None
        rva = ptr_va - image_base
        try:
            foff = pe.get_offset_from_rva(rva)
        except Exception:
            return None
        if foff < 0 or foff + slen > len(raw):
            return None
        try:
            s = raw[foff : foff + slen].decode("utf-8")
            if all(ch >= " " for ch in s):
                return s
        except Exception:
            pass
        return None

    for off in range(sec_off, sec_end - 16, 8):
        s = read_go_str(off)
        if s and s.startswith("WEBR_") and 8 <= len(s) <= 24:
            base_slot = off - 7 * 16
            slot_names = [
                "version",
                "tcp_c2_host",
                "tcp_c2_port",
                "plain_tcp",
                "transport_mode",
                "http_c2_primary",
                "http_c2_backup",
                "instance_mutex",
                "static_install",
                "watchdog_enabled",
                "stealer_enabled",
                "autosync_mode",
                "vss_fallback",
                "keylogger_autostart",
                "screenshots_in_zip",
                "vm_protect_block",
                "install_subdir",
                "install_filename",
            ]
            extracted: dict[str, Any] = {}
            valid_count = 0
            for idx_s, name in enumerate(slot_names):
                val = read_go_str(base_slot + idx_s * 16)
                if val is not None:
                    extracted[name] = val
                    valid_count += 1
            if valid_count >= 12:
                return {
                    "rat_family": "WebRAT v2.0.0 (Go x64 Implant)",
                    "cipher": "Go .data String-Header Table",
                    "watchdog_mutex": f"{s}_wd" if extracted.get("watchdog_enabled") == "true" else None,
                    "config": extracted,
                }
    return None


def extract_webrat_salat_v1_vault(raw: bytes) -> dict[str, Any] | None:
    magic = b"\xa5\xa7\xa5\xa5"
    pos = raw.find(magic)
    if pos == -1 or pos + 0x204 * 3 > len(raw):
        return None
    if raw[pos + 0x204 : pos + 0x204 + 4] != magic:
        return None

    def deobf_record(rec516: bytes) -> int:
        words = list(struct.unpack_from("<128I", rec516, 4))
        out_bytes = bytearray()
        for i, w in enumerate(words):
            shift = (-4 * i) & 31
            rot = ((w << shift) | (w >> (32 - shift))) & 0xFFFFFFFF if shift else w
            w_p = rot ^ ((4 * i) & 0xFFFFFFFF) ^ 0x9E3779B9
            out_bytes.extend(struct.pack(">I", w_p))
        return int.from_bytes(out_bytes, "big")

    rsa_n = deobf_record(raw[pos : pos + 0x204])
    if rsa_n.bit_length() < 2048:
        return None

    md5_biba = bytearray(hashlib.md5(b"biba").digest())
    for i in range(1, len(md5_biba)):
        md5_biba[i] ^= md5_biba[i - 1]
    aes_key = bytes(md5_biba)
    xor_phrase = bytes.fromhex("d0af20d0bbd18ed0b1d0bbd18e20d181d0bed181d0b0d182d18c")

    decrypted_c2s: list[str] = []
    cur = pos + 0x204
    for _ in range(16):
        if cur + 0x204 > len(raw) or raw[cur : cur + 4] != magic:
            break
        c_int = deobf_record(raw[cur : cur + 0x204])
        cur += 0x204
        try:
            m_int = pow(c_int, 65537, rsa_n)
            m_bytes = m_int.to_bytes(512, "big").lstrip(b"\x00")
            if m_bytes.startswith(b"\x01") and b"\x00" in m_bytes:
                m_bytes = m_bytes[m_bytes.index(b"\x00") + 1 :]
            b1 = bytes.fromhex(m_bytes.decode("ascii").strip())
            step = bytearray(b1[i] ^ xor_phrase[i % len(xor_phrase)] for i in range(len(b1)))
            for i in range(len(step) - 1, 0, -1):
                step[i] ^= step[i - 1]
            b2 = bytes.fromhex(step.decode("ascii").strip())
            nonce, ct_tag = b2[:12], b2[12:]
            pt = AES.new(aes_key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct_tag[:-16], ct_tag[-16:])
            decrypted_c2s.append(pt.decode("utf-8", errors="replace"))
        except Exception:
            continue

    if decrypted_c2s:
        return {
            "rat_family": "WebRAT v0.28.x / Salat (TON Dead-Drop)",
            "cipher": "4-Layer ROTL + RSA-4096 + CumXOR + AES-128-GCM",
            "c2_endpoints": decrypted_c2s,
        }
    return None


def extract_sheetrat_c2_static(raw: bytes) -> dict[str, Any] | None:
    matches = SHEETRAT_URL_RE.findall(raw)
    matches.extend(SHEETRAT_URL_RE.findall(raw[::2]))
    if not matches:
        return None

    spreadsheets = sorted({m[0].decode("ascii", errors="ignore") for m in matches if m[0]})
    ranges = sorted({m[1].decode("ascii", errors="ignore") for m in matches if m[1]})
    sa_emails = sorted(
        {e.decode("ascii", errors="ignore") for e in GCP_SA_EMAIL_RE.findall(raw) + GCP_SA_EMAIL_RE.findall(raw[::2])}
    )
    if not sa_emails and b"oauth2.googleapis.com/token" not in raw:
        return None
    return {
        "rat_family": "SheetRAT (Google Sheets API v4 C2)",
        "cipher": "HTTPS Cloud API + GCP Service Account",
        "spreadsheet_ids": spreadsheets,
        "cell_ranges": ranges[:15],
        "service_account_emails": sa_emails,
    }


def try_decrypt_remcos_rc4(pe: pefile.PE) -> dict[str, Any] | None:
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            return None
        for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if entry.id != pefile.RESOURCE_TYPE.get("RT_RCDATA", 10) or not hasattr(entry, "directory"):
                continue
            for res_id in entry.directory.entries:
                rname = str(res_id.name) if res_id.name else ""
                if rname.upper() != "SETTINGS" or not hasattr(res_id, "directory"):
                    continue
                for lang in res_id.directory.entries:
                    rva = lang.data.struct.OffsetToData
                    size = lang.data.struct.Size
                    if size < 16 or size > 65536:
                        continue
                    blob = pe.get_data(rva, size)
                    klen = blob[0]
                    if klen == 0 or 1 + klen >= len(blob):
                        continue
                    rc4_key = blob[1 : 1 + klen]
                    decrypted = ARC4.new(rc4_key).decrypt(blob[1 + klen :])
                    strings = [
                        s.decode("latin1", errors="ignore").strip()
                        for s in re.findall(rb"[\x20-\x7e]{4,120}", decrypted)
                    ]
                    hosts = [s for s in strings if re.search(r"[a-zA-Z0-9.-]+\.[a-zA-Z0-9-]+:\d{2,5}", s)]
                    if hosts:
                        return {
                            "rat_family": "Remcos RAT",
                            "cipher": "RC4 (RT_RCDATA SETTINGS)",
                            "rc4_key_hex": rc4_key.hex(),
                            "hosts": hosts[:10],
                            "decrypted_fields": strings[:20],
                        }
    except Exception:
        pass
    return None


def try_decrypt_xworm_config(user_strings: list[str]) -> dict[str, Any] | None:
    mutex_candidates = [
        s for s in user_strings if 10 <= len(s) <= 24 and re.fullmatch(r"[A-Za-z0-9]{10,24}", s)
    ]
    b64_candidates = []
    for s in user_strings:
        if 20 <= len(s) <= 256 and len(s) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+=*", s):
            try:
                raw = base64.b64decode(s, validate=True)
                if len(raw) >= 16 and len(raw) % 16 == 0:
                    b64_candidates.append(raw)
            except Exception:
                continue

    if not mutex_candidates or not b64_candidates:
        return None

    for mtx in mutex_candidates[:80]:
        md5_16 = hashlib.md5(mtx.encode("utf-8", errors="ignore")).digest()
        cipher = AES.new(md5_16 + md5_16, AES.MODE_ECB)
        dec: list[str] = []
        for ct in b64_candidates:
            try:
                pt = cipher.decrypt(ct)
                pad = pt[-1]
                if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad):
                    pt = pt[:-pad]
                txt = pt.decode("utf-8")
                if txt and all(32 <= ord(ch) < 127 for ch in txt):
                    dec.append(txt)
            except Exception:
                continue
        if len(dec) >= 3:
            hosts = [x for x in dec if re.search(r"\.[a-zA-Z]{2,}|\d+\.\d+\.\d+\.\d+", x)]
            return {
                "rat_family": "XWorm RAT",
                "cipher": "AES-256-ECB (MD5 Mutex Key)",
                "mutex_seed": mtx,
                "hosts": hosts[:5],
                "decrypted_fields": dec,
            }
    return None


def try_decrypt_async_quasar_pulsar_liberium_config(
    user_strings: list[str], custom_salts: list[bytes]
) -> dict[str, Any] | None:
    if any("Google\\CrashReports" in s for s in user_strings) and "cvls0" in user_strings:
        urls = [s for s in user_strings if s.startswith(("http://", "https://"))]
        return {
            "rat_family": "Liberium / Intelix (CvMega Loader)",
            "cipher": "XOR('cvls0') + Google\\CrashReports XOR(66) Plugin Cache",
            "c2_endpoints": urls[:10],
        }

    enc_blobs: list[bytes] = []
    key_candidates: list[str] = []
    for s in user_strings:
        if 16 <= len(s) <= 64 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
            key_candidates.append(s)
        if 64 <= len(s) <= 512 and len(s) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+=*", s):
            try:
                raw = base64.b64decode(s, validate=True)
                if len(raw) >= 64 and (len(raw) - 48) % 16 == 0:
                    enc_blobs.append(raw)
            except Exception:
                continue

    if len(enc_blobs) < 2 or not key_candidates:
        return None

    salts = [ASYNCRAT_DEFAULT_SALT] + custom_salts[:4]
    for salt in salts:
        for mk in key_candidates[:30]:
            try:
                pw_variants = [mk.encode("utf-8")]
                try:
                    pw_variants.insert(0, base64.b64decode(mk, validate=True))
                except Exception:
                    pass
                for pw in pw_variants:
                    aes_key = PBKDF2(pw, salt, dkLen=32, count=50000, hmac_hash_module=SHA1)
                    dec_fields: list[str] = []
                    for blob in enc_blobs:
                        iv, ct = blob[32:48], blob[48:]
                        pt = AES.new(aes_key, AES.MODE_CBC, iv).decrypt(ct)
                        pad = pt[-1]
                        if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad):
                            txt = pt[:-pad].decode("utf-8")
                            if txt and all(32 <= ord(ch) < 127 for ch in txt):
                                dec_fields.append(txt)
                    if len(dec_fields) >= 2:
                        hosts = [x for x in dec_fields if re.search(r"\.[a-zA-Z]{2,}|\d+\.\d+\.\d+\.\d+", x)]
                        return {
                            "rat_family": "AsyncRAT / Liberium / VenomRAT / Quasar / Pulsar",
                            "cipher": "AES-256-CBC (PBKDF2-SHA1 50k)",
                            "master_key": mk,
                            "salt_hex": salt.hex(),
                            "hosts": hosts[:5],
                            "decrypted_fields": dec_fields,
                        }
            except Exception:
                continue
    return None


def run_die_static(filepath: Path) -> list[str]:
    die_cli = resolve_die_cli()
    if not die_cli or filepath.suffix.lower() == ".zip":
        return []
    try:
        si = None
        flags = 0
        if os.name == "nt":
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            flags = subprocess.CREATE_NO_WINDOW
        res = subprocess.run(
            [str(die_cli), "-j", str(filepath.resolve())],
            cwd=str(die_cli.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            startupinfo=si,
            creationflags=flags,
            timeout=15,
        )
        data = json.loads(res.stdout)
        detects = []
        for item in data.get("detects", []):
            for val in item.get("values", []):
                s = f"{val.get('type', '')}: {val.get('name', '')} {val.get('version', '')}".strip()
                if s and s != "Unknown: Unknown":
                    detects.append(s)
        return detects
    except Exception:
        return []


_YARA_COMPILE_CACHE: dict[tuple[str, tuple[tuple[str, int], ...]], list[tuple[str, Any]]] = {}


def _get_compiled_yara_rules(rules_dir: Path) -> list[tuple[str, Any]]:
    if not rules_dir.exists():
        return []
    yar_paths = sorted(rules_dir.glob("*.yar"))
    sig = tuple((p.name, p.stat().st_mtime_ns) for p in yar_paths if p.is_file())
    cache_key = (str(rules_dir.resolve()), sig)
    cached = _YARA_COMPILE_CACHE.get(cache_key)
    if cached is not None:
        return cached

    compiled_list: list[tuple[str, Any]] = []
    for p in yar_paths:
        try:
            src_txt = p.read_text(encoding="utf-8", errors="ignore")
            if not src_txt.strip():
                continue
            compiled_list.append((p.stem, yara.compile(source=src_txt)))
        except Exception:
            continue

    if len(_YARA_COMPILE_CACHE) > 4:
        _YARA_COMPILE_CACHE.clear()
    _YARA_COMPILE_CACHE[cache_key] = compiled_list
    return compiled_list


def run_yara_static(data: bytes, rules_dir: Path) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    for ns, compiled in _get_compiled_yara_rules(rules_dir):
        try:
            for m in compiled.match(data=data):
                fam = m.meta.get("threat_name") or m.meta.get("malware_family") or m.rule
                hits.append({"namespace": ns, "rule": m.rule, "family": str(fam)})
        except Exception:
            continue
    return hits


def try_decrypt_liberium_bijection_config(dn: dnfile.dnPE, user_strings: list[str]) -> dict[str, Any] | None:
    perm95 = [
        s
        for s in user_strings[:300]
        if len(s) == 95 and len(set(s)) == 95 and all(0x20 <= ord(c) <= 0x7E for c in s)
    ]
    if len(perm95) < 2:
        return None

    host_port_re = re.compile(r"^([A-Za-z0-9.-]+\.[A-Za-z]{2,12}|\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$")

    for i, a_src in enumerate(perm95[:6]):
        for j, a_dst in enumerate(perm95[:6]):
            if i == j:
                continue
            trans = str.maketrans(a_src, a_dst)
            decoded = [s.translate(trans) for s in user_strings[:260] if s not in (a_src, a_dst)]
            dec_set = set(decoded)

            has_amsi = "AmsiScanBuffer" in dec_set
            has_etw = "EtwEventWrite" in dec_set
            has_markers = any(
                m in dec_set
                for m in ("AppInit_DLLs", "SaveInvoke", "Plugin.Plugin", "Software\\gogoduck", "TrustedInsraller")
            )
            if not ((has_amsi and has_etw and has_markers) or (has_markers and (has_amsi or has_etw))):
                continue

            c2_hosts: list[str] = []
            install_paths: list[str] = []
            sched_tasks: list[str] = []
            ver_str = ""
            mutex_val = ""

            for idx_d, ds in enumerate(decoded):
                for part in ds.split(","):
                    part = part.strip()
                    m_hp = host_port_re.match(part)
                    if m_hp and 1 <= int(m_hp.group(2)) <= 65535:
                        c2_hosts.append(part)
                if re.fullmatch(r"\d+\.\d+(?:\.\d+)?", ds) and not ver_str:
                    ver_str = ds
                    if idx_d + 1 < len(decoded) and 8 <= len(decoded[idx_d + 1]) <= 48:
                        mutex_val = decoded[idx_d + 1]
                if ds.startswith("%") and (ds.lower().endswith(".exe") or ds.lower().endswith(".dll")):
                    install_paths.append(ds)
                elif ds.startswith("Microsoft\\") and "\\" in ds:
                    sched_tasks.append(ds)

            res_blobs: list[tuple[str, bytes]] = []
            try:
                for r in dn.net.resources or []:
                    if isinstance(r.data, (bytes, bytearray)) and len(r.data) >= 64:
                        res_blobs.append((str(r.name), bytes(r.data)))
            except Exception:
                pass

            rc4_key = ""
            cert_cn = ""
            stage2_rootkit = ""
            if res_blobs:
                key_cands = [s for s in decoded[:80] if 8 <= len(s) <= 48 and " " not in s and "\\" not in s]
                for cand in key_cands:
                    kb = cand.encode("utf-8", errors="ignore")
                    if not kb:
                        continue
                    matched_key = False
                    for _, rdata in res_blobs:
                        head4 = ARC4.new(kb).decrypt(rdata[:4])
                        if head4[:2] == b"\x30\x82":
                            matched_key = True
                            full_cert = ARC4.new(kb).decrypt(rdata[: min(len(rdata), 16384)])
                            oid_pos = full_cert.find(b"\x06\x03\x55\x04\x03")
                            if oid_pos != -1 and oid_pos + 8 <= len(full_cert):
                                cn_len = full_cert[oid_pos + 6]
                                if 2 <= cn_len <= 64 and oid_pos + 7 + cn_len <= len(full_cert):
                                    cert_cn = full_cert[oid_pos + 7 : oid_pos + 7 + cn_len].decode("ascii", errors="replace")
                        elif head4[:2] == b"MZ":
                            matched_key = True
                            full_pe = ARC4.new(kb).decrypt(rdata[: min(len(rdata), 524288)])
                            if b".0Dev" in full_pe and b"NtQuerySystemInformation" in full_pe:
                                stage2_rootkit = "Embedded x64 r77 / .0Dev AppInit_DLLs Rootkit"
                    if matched_key:
                        rc4_key = cand
                        break

            fam_label = f"Liberium RAT v{ver_str}" if ver_str else "Liberium RAT"
            out_cfg: dict[str, Any] = {
                "rat_family": fam_label,
                "cipher": ".NET #US 95-Char Bijection + RC4 ManifestResource",
                "hosts": list(dict.fromkeys(c2_hosts)),
            }
            if mutex_val:
                out_cfg["mutex"] = mutex_val
            if rc4_key:
                out_cfg["rc4_resource_key"] = rc4_key
            if cert_cn:
                out_cfg["tls_common_name"] = cert_cn
            if install_paths:
                out_cfg["install_paths"] = list(dict.fromkeys(install_paths))
            if sched_tasks:
                out_cfg["scheduled_tasks"] = list(dict.fromkeys(sched_tasks))
            if stage2_rootkit:
                out_cfg["stage2_rootkit"] = stage2_rootkit
            return out_cfg
    return None


def extract_native_r77_rootkit_static(raw_bytes: bytes) -> dict[str, Any] | None:
    if len(raw_bytes) >= 0x400 and raw_bytes[:2] == b"MZ":
        if b".0Dev" in raw_bytes and b"NtQuerySystemInformation" in raw_bytes and (
            b"ZwQueryDirectoryFile" in raw_bytes or b"NtQueryDirectoryFile" in raw_bytes
        ):
            return {
                "rat_family": "Liberium r77 Rootkit",
                "module_type": "Usermode API-Hooking AppInit_DLLs Rootkit (.0Dev)",
                "hooked_apis": ["NtQuerySystemInformation", "ZwQueryDirectoryFile"],
            }
        has_gomo_ipc = (
            b"G\x00l\x00o\x00b\x00a\x00l\x00\\\x00G\x00o\x00m\x00o\x00R\x00a\x00t\x00_\x00U" in raw_bytes
            or b"L\x00o\x00c\x00a\x00l\x00\\\x00G\x00o\x00m\x00o\x00R\x00a\x00t\x00_\x00U" in raw_bytes
            or b"JunkKit.dll" in raw_bytes
        )
        if has_gomo_ipc and (b"NtQuerySystemInf" in raw_bytes or b"NtQueryDirectory" in raw_bytes):
            return {
                "rat_family": "GomoRAT / LiberiumRecode Rootkit (RecodeKit/JunkKit)",
                "module_type": "Native Usermode API-Hooking Rootkit",
                "ipc_section": "Global\\GomoRat_U / Local\\GomoRat_UM",
                "hooked_apis": [
                    "NtQuerySystemInformation",
                    "NtQueryDirectoryFile",
                    "NtEnumerateValueKey",
                    "GetExtendedTcpTable",
                ],
            }
        if (
            len(raw_bytes) < 1024 * 1024
            and b"\\\\.\\PhysicalDrive0" in raw_bytes
            and b"WriteFile" in raw_bytes
            and (b"RtlAdjustPrivilege" in raw_bytes or b"ExitWindowsEx" in raw_bytes)
        ):
            return {
                "rat_family": "Winlocker / MBR Overwriter (PhysicalDrive0)",
                "lock_mechanisms": ["Direct LBA 0 PhysicalDrive0 Overwrite", "ExitWindowsEx Reboot"],
                "unlock_passwords": [],
                "unlock_hashes": [],
            }
    return None


def analyze_dotnet_bytes_static(raw_pe: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {
        "is_dotnet": False,
        "virtualized_koivm": False,
        "suspicious_pinvokes": [],
        "rat_indicators": [],
        "extracted_config": None,
    }
    try:
        dn = dnfile.dnPE(data=raw_pe)
        if not dn.net:
            return info
        info["is_dotnet"] = True
    except Exception:
        return info

    for sec in dn.sections:
        sname = sec.Name.rstrip(b"\x00").decode("latin1", errors="ignore")
        if sname in (".o_o", ".koi") or sname.startswith(".RO"):
            info["virtualized_koivm"] = True
            info["rat_indicators"].append(f"KoiVM/Beds-Protector section: {sname}")

    rat_apis = {
        "RtlSetProcessIsCritical",
        "NtSetInformationProcess",
        "CreateDesktopA",
        "CreateDesktopW",
        "SetThreadDesktop",
        "PrintWindow",
        "AmsiScanBuffer",
        "EtwEventWrite",
        "VirtualAllocEx",
        "WriteProcessMemory",
        "NtUnmapViewOfSection",
        "SetWindowsHookExA",
        "SetWindowsHookExW",
        "AddClipboardFormatListener",
        "capCreateCaptureWindowA",
        "waveInOpen",
    }
    try:
        if dn.net.mdtables.ImplMap:
            for row in dn.net.mdtables.ImplMap:
                imp_name = str(row.ImportName or "")
                if imp_name in rat_apis:
                    info["suspicious_pinvokes"].append(imp_name)
    except Exception:
        pass

    user_strings_with_off: list[tuple[int, str]] = []
    user_strings: list[str] = []
    try:
        us = dn.net.user_strings
        if us:
            offset = 1
            raw_us = us.get_data_at_offset(0, us.sizeof())
            while offset < len(raw_us):
                cur_off = offset
                b0 = raw_us[offset]
                if b0 == 0:
                    offset += 1
                    continue
                if (b0 & 0x80) == 0:
                    length, hdr = b0, 1
                elif (b0 & 0xC0) == 0x80 and offset + 1 < len(raw_us):
                    length, hdr = ((b0 & 0x3F) << 8) | raw_us[offset + 1], 2
                elif (b0 & 0xE0) == 0xC0 and offset + 3 < len(raw_us):
                    length, hdr = (
                        ((b0 & 0x1F) << 24)
                        | (raw_us[offset + 1] << 16)
                        | (raw_us[offset + 2] << 8)
                        | raw_us[offset + 3],
                        4,
                    )
                else:
                    break
                start, end = offset + hdr, offset + hdr + length
                if end > len(raw_us) or length <= 1:
                    offset = max(offset + 1, end)
                    continue
                try:
                    s_dec = raw_us[start : end - 1].decode("utf-16le", errors="ignore")
                    if s_dec:
                        user_strings.append(s_dec)
                        user_strings_with_off.append((cur_off, s_dec))
                except Exception:
                    pass
                offset = end
    except Exception:
        pass

    custom_salts: list[bytes] = []
    try:
        rva_tbl = getattr(dn.net.mdtables, "FieldRva", None) or getattr(dn.net.mdtables, "FieldRVA", None)
        if rva_tbl:
            for row in rva_tbl:
                off = dn.get_offset_from_rva(row.Rva)
                if 0 <= off <= len(raw_pe) - 32:
                    cand = raw_pe[off : off + 32]
                    if shannon_entropy(cand) >= 4.2:
                        custom_salts.append(cand)
    except Exception:
        pass

    markers = {
        "Add-MpPreference -Exclusion": "RAT Defender Exclusion Tampering",
        "/sc minute /mo 1": "XWorm Minute-Task Persistence",
        "<Xwormmm>": "XWorm Protocol Splitter",
        "get_ActivatePong": "AsyncRAT / DcRAT Protocol",
        "HVNC_REPLY_MESSAGE": "AsyncRAT / VenomRAT HVNC Protocol",
        "Liberix_Server": "Liberium / Liberix RAT Certificate",
        "Google\\CrashReports": "Liberium / Intelix Registry Plugin Loader",
        "NonEuclid": "SheetRAT / NonEuclid RAT",
        "ShadowRoot": "Liberium / ShadowRoot RAT",
        "Pulsar.Common": "Pulsar RAT",
        "Quasar.Common": "QuasarRAT",
        "XenoClient": "XenoRAT",
        "PureHVNC": "PureHVNC",
        "Orcus.Shared.Communication": "Orcus RAT",
        "OpenRatInst": "OpenRAT Client",
        "BatRat_SecKey_": "Bat sRAT C2 Auth",
        "WinHostService_": "Bat sRAT Mutex",
        "PayloadSource.zip": "PureRAT / PCLoader Stage-2 Resource",
        "stadrmoOn1": "PureRAT v4.0 Mutex",
        "GomoRat_ExplorerReset": "GomoRAT v2.0 / LiberiumRecode Client",
        "GomoRat_UM2": "GomoRAT v2.0 Usermode Rootkit IPC",
        "Software\\pedik": "GomoRAT / LiberiumRecode Persistence Marker",
        "[GHI] Processing command": "GomoRAT Hidden Installers Plugin",
        "Error Clipboard: ": "GomoRAT / Liberium Crypto Clipper",
        "UX-Cryptor": "GomoRAT UX-Cryptor Stub",
    }
    for us_str in user_strings:
        for needle, desc in markers.items():
            if needle.lower() in us_str.lower() and desc not in info["rat_indicators"]:
                info["rat_indicators"].append(desc)

    for raw_tag, raw_desc in (
        (b"Client.Helper.JunkKit", "GomoRAT v2.0 / LiberiumRecode Client"),
        (b"Client.Helper.AsmiAndETW", "GomoRAT / LiberiumRecode AMSI+ETW Bypass"),
        (b"J0in3r.BitmapDecoder", "GomoRAT Dropper / Joiner"),
        (b"Stealer.Salsa", "Bat sRAT / Stealer.Salsa"),
    ):
        if raw_tag in raw_pe and raw_desc not in info["rat_indicators"]:
            info["rat_indicators"].append(raw_desc)

    if (
        "AmsiScanBuffer" in user_strings
        and "amsi.dll" in user_strings
        and b"VirtualProtect" in raw_pe
        and b"WriteByte" in raw_pe
    ):
        info["il_amsi_patch"] = True
        if "IL Byte-Write AMSI Patch" not in info["rat_indicators"]:
            info["rat_indicators"].append("IL Byte-Write AMSI Patch")

    cfg = try_decrypt_xworm_config(user_strings)
    if not cfg:
        cfg = try_decrypt_async_quasar_pulsar_liberium_config(user_strings, custom_salts)
    if not cfg:
        cfg = try_decrypt_liberium_bijection_config(dn, user_strings)
    if not cfg:
        cfg = try_extract_openrat_config(dn, user_strings_with_off, raw_pe)
    if not cfg:
        cfg = try_extract_bat_srat_config(dn, user_strings, raw_pe)
    if not cfg:
        cfg = try_extract_purerat_protobuf_config(user_strings, raw_pe)
    if not cfg:
        cfg = try_extract_gomorat_config(raw_pe, user_strings)
    is_rat_assembly = bool(info["rat_indicators"]) or any(
        k in raw_pe for k in (b"Client.Helper.", b"Plugin.Plugin", b"AsmiAndETW", b"SecrityHidden")
    ) or any(s in ("Defender+", "FireWall+", "Pong", "Invoke") for s in user_strings)
    if not cfg and not is_rat_assembly:
        cfg = try_extract_winlocker_unlock_info(raw_pe, dn=dn, user_strings_with_off=user_strings_with_off)
    if cfg:
        info["extracted_config"] = cfg

    stage2 = try_unpack_openrat_aes_gzip_loader(user_strings)
    if not stage2:
        stage2 = try_unpack_vanish_fib_gzip_loader(dn, raw_pe)
    if not stage2:
        stage2 = try_unpack_purerat_pcloader(dn, raw_pe, user_strings)
    if stage2:
        info["_unpacked_stage2_bytes"] = stage2

    return info


def _bounded_gunzip_or_raw(blob: bytes, limit: int = 16 * 1024 * 1024) -> bytes:
    if len(blob) >= 10 and blob[:2] == b"\x1f\x8b":
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = d.decompress(blob, limit)
            if out:
                return out
        except Exception:
            pass
    return blob


def _iter_dotnet_methods_il(dn: dnfile.dnPE, raw_pe: bytes) -> list[tuple[int, str, bytes]]:
    methods: list[tuple[int, str, bytes]] = []
    if not dn.net or not dn.net.mdtables or not dn.net.mdtables.MethodDef:
        return methods
    for idx, m in enumerate(dn.net.mdtables.MethodDef):
        if not m.Rva:
            continue
        try:
            off = dn.get_offset_from_rva(m.Rva)
            if off < 0 or off >= len(raw_pe):
                continue
            b0 = raw_pe[off]
            if (b0 & 3) == 2:
                sz = b0 >> 2
                hdr = 1
            elif (b0 & 3) == 3 and off + 12 <= len(raw_pe):
                sz = struct.unpack_from("<I", raw_pe, off + 4)[0]
                hdr = (raw_pe[off + 1] >> 4) * 4
            else:
                continue
            if hdr >= 1 and 0 < sz <= 1048576 and off + hdr + sz <= len(raw_pe):
                methods.append((idx + 1, str(m.Name or ""), raw_pe[off + hdr : off + hdr + sz]))
        except Exception:
            continue
    return methods


def _get_fieldrva_bytes(dn: dnfile.dnPE, raw_pe: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    tbl = getattr(dn.net.mdtables, "FieldRva", None) or getattr(dn.net.mdtables, "FieldRVA", None)
    if not tbl:
        return out
    for row in tbl:
        try:
            off = dn.get_offset_from_rva(row.Rva)
            fidx = int(getattr(row.Field, "row_index", 0) or 0)
            if fidx > 0 and 0 <= off < len(raw_pe):
                out[0x04000000 | fidx] = raw_pe[off : min(len(raw_pe), off + 512)]
        except Exception:
            continue
    return out


def _read_il_int(code: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(code):
        return None
    op = code[pos]
    if 0x16 <= op <= 0x1E:
        return (op - 0x16, pos + 1)
    if op == 0x15:
        return (-1, pos + 1)
    if op == 0x1F and pos + 2 <= len(code):
        return (struct.unpack_from("b", code, pos + 1)[0], pos + 2)
    if op == 0x20 and pos + 5 <= len(code):
        return (struct.unpack_from("<i", code, pos + 1)[0], pos + 5)
    return None


def try_unpack_openrat_aes_gzip_loader(user_strings: list[str]) -> bytes | None:
    b64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    b64_strs = [s for s in user_strings if len(s) >= 24 and set(s) <= b64_chars]
    if len(b64_strs) < 4:
        return None

    key_iv_cands: list[bytes] = []
    payload_chunks: list[str] = []
    for s in b64_strs:
        try:
            pad = (-len(s)) % 4
            dec = base64.b64decode(s + ("=" * pad), validate=True) if pad == 0 else b""
            if len(s) == 64 and len(dec) == 48:
                key_iv_cands.append(dec)
                continue
        except Exception:
            pass
        payload_chunks.append(s)

    if not key_iv_cands or len(payload_chunks) < 2:
        return None

    joined = "".join(payload_chunks)
    pad = (-len(joined)) % 4
    try:
        ct = base64.b64decode(joined + ("=" * pad), validate=False)
    except Exception:
        return None
    if len(ct) < 32 or (len(ct) % 16) != 0:
        return None

    for kv in key_iv_cands:
        try:
            pt = AES.new(kv[:32], AES.MODE_CBC, kv[32:48]).decrypt(ct)
            pad_len = pt[-1]
            if 1 <= pad_len <= 16 and pt.endswith(bytes([pad_len]) * pad_len):
                pt = pt[:-pad_len]
            unpacked = _bounded_gunzip_or_raw(pt, MAX_UNPACKED_RAM_BYTES)
            if len(unpacked) >= 512 and unpacked[:2] == b"MZ":
                return unpacked
        except Exception:
            continue
    return None


def _parse_cctor_static_ints(methods: list[tuple[int, str, bytes]]) -> dict[int, int]:
    vals: dict[int, int] = {}
    for _, name, code in methods:
        if name != ".cctor":
            continue
        pos = 0
        while pos < len(code):
            res = _read_il_int(code, pos)
            if res is not None:
                val, npos = res
                if npos + 5 <= len(code) and code[npos] == 0x80:
                    ftok = struct.unpack_from("<I", code, npos + 1)[0]
                    vals[ftok] = val & 0xFF
                    pos = npos + 5
                    continue
            pos += 1
    return vals


def _extract_vanish_call_args(methods: list[tuple[int, str, bytes]], target_tok: int, cctor_ints: dict[int, int]) -> list[int] | None:
    call_sig = b"\x28" + struct.pack("<I", target_tok)
    for _, _, code in methods:
        pos = code.find(call_sig)
        if pos < 15:
            continue
        ftoks = []
        p = max(0, pos - 20)
        while p <= pos - 5:
            if code[p] == 0x7E:
                ft = struct.unpack_from("<I", code, p + 1)[0]
                if ft in cctor_ints:
                    ftoks.append(cctor_ints[ft])
                    p += 5
                    continue
            p += 1
        if len(ftoks) >= 3:
            return ftoks[-3:]
    return None


def try_unpack_vanish_fib_gzip_loader(dn: dnfile.dnPE, raw_pe: bytes) -> bytes | None:
    if not dn.net or not dn.net.struct or not dn.net.mdtables or not dn.net.mdtables.ManifestResource:
        return None
    methods = _iter_dotnet_methods_il(dn, raw_pe)
    field_rvas = _get_fieldrva_bytes(dn, raw_pe)
    if not methods or not field_rvas:
        return None

    cctor_ints = _parse_cctor_static_ints(methods)
    r_rva = getattr(dn.net.struct, "ResourcesRva", 0)
    if not r_rva:
        return None

    for mid, _, code in methods:
        m = re.search(rb"\x1e\x8d.{4}\x25\xd0(.{4})", code, re.DOTALL)
        if not m:
            continue
        ktok = struct.unpack_from("<I", m.group(1), 0)[0]
        key8 = field_rvas.get(ktok, b"")[:8]
        if len(key8) != 8:
            continue

        mtok = 0x06000000 | mid
        args = _extract_vanish_call_args(methods, mtok, cctor_ints) or [0x7A, 0xDB, 0x38]
        step_xors = [args[code[i] - 3] for i in range(len(code) - 1) if code[i + 1] == 0x61 and code[i] in (3, 4, 5)]
        if len(step_xors) < 3:
            step_xors = [args[2], args[1], args[0]]

        mod_matches: list[tuple[int, int]] = []
        idx = 0
        while idx < len(code):
            if code[idx : idx + 1] in (b"\x08", b"\x09") and idx + 1 < len(code):
                r1 = _read_il_int(code, idx + 1)
                if r1 and r1[1] < len(code) and code[r1[1]] == 0x5D:
                    r2 = _read_il_int(code, r1[1] + 1)
                    if r2 and r2[1] + 2 < len(code) and code[r2[1]] == 0x58 and code[r2[1] + 1] == 0x61:
                        mod_matches.append((max(1, r1[0]), r2[0]))
                        idx = r2[1] + 2
                        continue
            idx += 1

        rot_m = re.search(rb"\x11.\x19\x63\x11.\x1b\x62\x60", code)
        if rot_m:
            rshift, lshift = 3, 5
        else:
            rot_m2 = re.search(rb"\x11.\x1f(.)\x63\x11.\x1f(.)\x62\x60", code)
            if rot_m2:
                rshift, lshift = rot_m2.group(1)[0] & 7, rot_m2.group(2)[0] & 7
            else:
                rshift, lshift = 3, 5

        if len(mod_matches) < 2:
            mod_matches = [(7, 9), (11, 4)]
        m1, o1 = mod_matches[0]
        m2, o2 = mod_matches[1]
        xk1, xk2, xk3 = step_xors[0], step_xors[1], step_xors[2]

        for rsrc in dn.net.mdtables.ManifestResource:
            try:
                f_off = dn.get_offset_from_rva(r_rva) + int(rsrc.Offset)
                if f_off < 0 or f_off + 4 > len(raw_pe):
                    continue
                sz = struct.unpack_from("<I", raw_pe, f_off)[0]
                if sz < 512 or f_off + 4 + sz > len(raw_pe) or sz > MAX_UNPACKED_RAM_BYTES:
                    continue
                enc = raw_pe[f_off + 4 : f_off + 4 + sz]
                head_len = min(16, len(enc))
                probe = bytearray(head_len)
                for i in range(head_len):
                    v = enc[i] ^ xk1 ^ ((i % m1) + o1)
                    v = v ^ xk2 ^ ((i % m2) + o2)
                    v = ((v >> rshift) | (v << lshift)) & 0xFF
                    probe[i] = v ^ xk3 ^ key8[i % 8]
                if probe[:2] != b"\x1f\x8b":
                    continue
                dec = bytearray(len(enc))
                for i, b in enumerate(enc):
                    v = b ^ xk1 ^ ((i % m1) + o1)
                    v = v ^ xk2 ^ ((i % m2) + o2)
                    v = ((v >> rshift) | (v << lshift)) & 0xFF
                    dec[i] = v ^ xk3 ^ key8[i % 8]
                unpacked = _bounded_gunzip_or_raw(bytes(dec), MAX_UNPACKED_RAM_BYTES)
                if len(unpacked) >= 512 and unpacked[:2] == b"MZ":
                    return unpacked
            except Exception:
                continue
    return None


def try_extract_openrat_config(dn: dnfile.dnPE, us_with_off: list[tuple[int, str]], raw_pe: bytes) -> dict[str, Any] | None:
    strings = [s for _, s in us_with_off]
    if not any("OpenRatInst" in s for s in strings):
        return None
    us_map = {off: s for off, s in us_with_off}
    methods = _iter_dotnet_methods_il(dn, raw_pe)

    c2_hosts: list[str] = []
    for _, _, code in methods:
        for m in re.finditer(rb"\x72(.{3})\x70(?:\x20(.{4})|\x1f(.))", code, re.DOTALL):
            us_off = int.from_bytes(m.group(1), "little")
            host = us_map.get(us_off, "")
            if host and re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,15}$|^\d{1,3}(?:\.\d{1,3}){3}$", host):
                port = struct.unpack_from("<i", m.group(2), 0)[0] if m.group(2) else (m.group(3)[0] if m.group(3) else 0)
                c2_hosts.append(f"{host}:{port}" if 1 <= port <= 65535 else host)

    if not c2_hosts:
        for s in strings:
            if re.match(r"^[A-Za-z0-9.-]+\.(?:net|com|org|ru|xyz|top|cc|pw|club|site|online|ddns\.net|linkpc\.net|duckdns\.org)$", s, re.I):
                c2_hosts.append(s)

    cfg: dict[str, Any] = {
        "rat_family": "OpenRAT (.NET)",
        "hosts": list(dict.fromkeys(c2_hosts)),
        "mutex": next((s for s in strings if "OpenRatInst" in s), "OpenRatInst"),
    }
    win_cls = [s for s in strings if s in ("OpenRatCam", "OpenRatDisp")]
    if win_cls:
        cfg["window_classes"] = win_cls
    if any("winlogon" in s.lower() for s in strings):
        cfg["persistence"] = "HKCU\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell -> C:\\ProgramData\\Microsoft\\RuntimeBroker\\RuntimeBroker.exe"
    return cfg


def try_extract_bat_srat_config(dn: dnfile.dnPE, user_strings: list[str], raw_pe: bytes) -> dict[str, Any] | None:
    is_bat = (
        any("WinHostService_" in s or "BatRat_SecKey_" in s or "X-Rat-Token" in s for s in user_strings)
        or b"Stealer.Salsa" in raw_pe
    )
    if not is_bat:
        return None

    c2_urls: list[str] = []
    tokens: list[str] = []
    mutex_val = ""
    tasks: list[str] = []

    for s in user_strings:
        if "http://" in s or "https://" in s:
            for u in re.findall(r"https?://[^\s\"'<>]{6,140}", s):
                u_low = u.lower()
                if "api.country.is" in u_low or "ipify.org" in u_low or "ip-api.com" in u_low:
                    continue
                c2_urls.append(u)
        if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?$", s) and not s.startswith(("127.", "0.")):
            c2_urls.append(s)
        if "WinHostService_" in s:
            mutex_val = s
        if s.startswith("BatRat_SecKey_"):
            tokens.append("X-Rat-Token=" + s)
        if s == "WindowsHostUpdateService" or s == "HostProcessSvchost":
            tasks.append(s)

    field_rvas = _get_fieldrva_bytes(dn, raw_pe)
    discovered_k0: int | None = None
    for chunk in field_rvas.values():
        if len(chunk) < 12:
            continue
        cand_k0 = chunk[0] ^ ord("h") ^ 1
        test_head = bytes(chunk[i] ^ cand_k0 ^ ((i % 7) + 1) for i in range(min(8, len(chunk))))
        if test_head.startswith((b"https://", b"http://")):
            discovered_k0 = cand_k0
            break
    if discovered_k0 is not None:
        skip_decoded = {"amsiscanbuffer", "ntdll.dll", "etweventwrite", "amsi.dll"}
        for chunk in field_rvas.values():
            dec_b = bytearray()
            for i, b in enumerate(chunk):
                v = b ^ discovered_k0 ^ ((i % 7) + 1)
                if 32 <= v < 127:
                    dec_b.append(v)
                else:
                    break
            s_dec = dec_b.decode("ascii", errors="ignore")
            if len(s_dec) >= 12 and s_dec.lower() not in skip_decoded:
                if s_dec.startswith(("http://", "https://")):
                    c2_urls.append(s_dec)
                elif any(c.isdigit() for c in s_dec) or "token" in s_dec.lower() or "key" in s_dec.lower():
                    tokens.append("X-Stager-Auth=" + s_dec)

    cfg: dict[str, Any] = {
        "rat_family": "Bat sRAT / Stealer.Salsa",
        "c2_endpoints": list(dict.fromkeys(c2_urls)),
    }
    if tokens:
        cfg["auth_tokens"] = list(dict.fromkeys(tokens))
    if mutex_val:
        cfg["mutex"] = mutex_val
    if tasks:
        cfg["persistence_markers"] = list(dict.fromkeys(tasks))
    return cfg


def _read_pb_varint(buf: bytes, pos: int) -> tuple[int, int] | None:
    val = 0
    shift = 0
    while pos < len(buf) and shift <= 63:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    return None


def _decode_pb_fields(buf: bytes) -> list[tuple[int, int, Any]]:
    fields: list[tuple[int, int, Any]] = []
    pos = 0
    while pos < len(buf):
        tag_res = _read_pb_varint(buf, pos)
        if not tag_res:
            return []
        tag, pos = tag_res
        fnum, wire = tag >> 3, tag & 7
        if fnum == 0:
            return []
        if wire == 0:
            val_res = _read_pb_varint(buf, pos)
            if not val_res:
                return []
            v, pos = val_res
            fields.append((fnum, wire, v))
        elif wire == 1:
            if pos + 8 > len(buf):
                return []
            fields.append((fnum, wire, buf[pos : pos + 8]))
            pos += 8
        elif wire == 2:
            len_res = _read_pb_varint(buf, pos)
            if not len_res:
                return []
            ln, pos = len_res
            if ln > len(buf) - pos:
                return []
            fields.append((fnum, wire, buf[pos : pos + ln]))
            pos += ln
        elif wire == 5:
            if pos + 4 > len(buf):
                return []
            fields.append((fnum, wire, buf[pos : pos + 4]))
            pos += 4
        else:
            return []
    return fields


def _try_gunzip_purerat_pb(pb_raw: bytes) -> list[tuple[int, int, Any]] | None:
    if len(pb_raw) >= 6 and pb_raw[:2] == b"\x1f\x8b":
        pb_raw = _bounded_gunzip_or_raw(pb_raw, 512 * 1024)
    elif len(pb_raw) >= 10 and pb_raw[4:6] == b"\x1f\x8b":
        pb_raw = _bounded_gunzip_or_raw(pb_raw[4:], 512 * 1024)
    if not pb_raw or len(pb_raw) > 256 * 1024:
        return None
    fields = _decode_pb_fields(pb_raw)
    return fields if fields else None


def try_extract_purerat_protobuf_config(user_strings: list[str], raw_pe: bytes) -> dict[str, Any] | None:
    """Decode PureRAT v4.0 GClass3 Protobuf+GZip config or detect PCLoader stub markers in RAM."""
    b64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    hosts: list[str] = []
    ports: list[int] = []
    cert_b64 = ""
    mutex = ""
    tag = ""
    extra_strings: list[str] = []

    for s in user_strings:
        if len(s) < 16 or len(s) > 16384 or not (set(s) <= b64_chars):
            continue
        pad = (-len(s)) % 4
        try:
            blob = base64.b64decode(s + ("=" * pad), validate=True)
        except Exception:
            continue
        fields = _try_gunzip_purerat_pb(blob)
        if not fields:
            continue

        cand_hosts: list[str] = []
        cand_ports: list[int] = []
        cand_cert = ""
        cand_mutex = ""
        cand_tag = ""
        cand_extra: list[str] = []

        for fnum, wire, val in fields:
            if fnum == 1 and wire == 2:
                h = val.decode("utf-8", errors="ignore").strip()
                if h and len(h) <= 128 and all(32 <= ord(c) < 127 for c in h):
                    cand_hosts.append(h)
            elif fnum == 2 and wire == 0:
                if 1 <= int(val) <= 65535:
                    cand_ports.append(int(val))
            elif fnum == 2 and wire == 2:
                ppos = 0
                while ppos < len(val):
                    pr = _read_pb_varint(val, ppos)
                    if not pr:
                        break
                    pv, ppos = pr
                    if 1 <= pv <= 65535:
                        cand_ports.append(pv)
            elif fnum == 3 and wire == 2:
                cand_cert = val.decode("ascii", errors="ignore").strip()
            elif fnum in (4, 7) and wire == 2:
                txt = val.decode("utf-8", errors="ignore").strip()
                if txt and all(32 <= ord(c) < 127 for c in txt):
                    if fnum == 4 and not cand_tag:
                        cand_tag = txt
                    else:
                        cand_extra.append(txt)
            elif fnum == 9 and wire == 2:
                cand_mutex = val.decode("utf-8", errors="ignore").strip()

        has_pure_cert = False
        if cand_cert:
            try:
                der = base64.b64decode(cand_cert, validate=False)
                if b"PureRAT" in der or b"PureHVNC" in der or cand_cert.startswith("MII"):
                    has_pure_cert = True
            except Exception:
                pass

        if cand_hosts and (cand_ports or has_pure_cert or cand_mutex):
            hosts, ports, cert_b64, mutex, tag, extra_strings = (
                cand_hosts,
                cand_ports,
                cand_cert,
                cand_mutex,
                cand_tag,
                cand_extra,
            )
            break

    if hosts:
        endpoints = []
        if len(ports) == 1:
            endpoints = [f"{h}:{ports[0]}" for h in hosts]
        elif len(ports) > 1 and len(ports) == len(hosts):
            endpoints = [f"{h}:{p}" for h, p in zip(hosts, ports)]
        elif ports:
            endpoints = [f"{hosts[0]}:{p}" for p in ports] + hosts[1:]
        else:
            endpoints = hosts

        cfg: dict[str, Any] = {
            "rat_family": "PureRAT v4.0 (GClass3 Protobuf)",
            "c2_endpoints": list(dict.fromkeys(endpoints)),
        }
        if mutex:
            cfg["mutex"] = mutex
        if tag:
            cfg["group_tag"] = tag
        if cert_b64:
            try:
                der = base64.b64decode(cert_b64, validate=False)
                cfg["x509_sha256"] = hashlib.sha256(der).hexdigest()
                if b"PureRAT Agent" in der:
                    cfg["x509_cn"] = "PureRAT Agent"
            except Exception:
                pass
        if extra_strings:
            cfg["notes"] = ", ".join(extra_strings[:4])
        return cfg

    if any("PayloadSource.zip" in s for s in user_strings) and (
        any("__KEY_B64__" in s or "__IV_B64__" in s for s in user_strings) or b"TripleDES" in raw_pe
    ):
        return {
            "rat_family": "PureRAT v4.0 / PCLoader",
            "loader": "TripleDES-CBC + GZip (PayloadSource.zip)",
            "notes": "PCLoader stub / template detected",
        }
    return None


def try_extract_gomorat_config(raw_pe: bytes, user_strings: list[str]) -> dict[str, Any] | None:
    """Extract GomoRAT v2.0 / LiberiumRecode client metadata and static endpoints."""
    is_gomo = (
        b"Client.Helper.JunkKit" in raw_pe
        or b"Client.Helper.AsmiAndETW" in raw_pe
        or any("GomoRat_UM2" in s or "GomoRat_ExplorerReset" in s or "Software\\pedik" in s for s in user_strings)
    )
    if not is_gomo:
        return None
    hosts: list[str] = []
    for s in user_strings:
        if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?$", s) and not s.startswith(("127.", "0.", "192.168.")):
            hosts.append(s)
        elif re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,15}(?::\d{2,5})?$", s) and not any(
            x in s.lower() for x in ("microsoft", "windows", "ipinfo.io", "pastebin", ".dll", ".exe", "system.")
        ):
            hosts.append(s)
    is_template = any(s in ("%Hosts%", "%Ports%", "%Mutex%") for s in user_strings)
    return {
        "rat_family": "GomoRAT v2.0 / LiberiumRecode",
        "c2_endpoints": list(dict.fromkeys(hosts)),
        "ipc_markers": [s for s in user_strings if "GomoRat_" in s][:6],
        "registry_marker": "Software\\pedik" if any("Software\\pedik" in s for s in user_strings) else "",
        "builder_stub_template": is_template,
    }


def try_extract_uxcore_overlay(raw_bytes: bytes) -> dict[str, str] | None:
    """Decrypt AES-256-CBC UXCFG001 / UXIMG001 / UXWAV001 overlay (UxLocker / Zelya / CatLocker)."""
    end = len(raw_bytes)
    cfg_blob = None
    has_img = False
    has_wav = False
    while end >= 12:
        magic = raw_bytes[end - 8 : end]
        if magic in (b"UXWAV001", b"UXIMG001", b"UXCFG001"):
            blen = struct.unpack_from("<I", raw_bytes, end - 12)[0]
            if blen == 0 or end - 12 - blen < 0:
                break
            blob = raw_bytes[end - 12 - blen : end - 12]
            if magic == b"UXWAV001":
                has_wav = True
            elif magic == b"UXIMG001":
                has_img = True
            elif magic == b"UXCFG001":
                cfg_blob = blob
            end = end - 12 - blen
        else:
            break
    if not cfg_blob or len(cfg_blob) < 32:
        return None
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad

        key = hashlib.sha256(b"ux-cfg-v1|ojb-2026|desk").digest()
        pt = unpad(AES.new(key, AES.MODE_CBC, cfg_blob[:16]).decrypt(cfg_blob[16:]), 16).decode(
            "utf-8", errors="replace"
        )
        parsed: dict[str, str] = {}
        for line in pt.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.replace("\\r", "\r").replace("\\n", "\n").replace("\\\\", "\\")
        if parsed:
            if has_img:
                parsed["_has_img"] = "1"
            if has_wav:
                parsed["_has_wav"] = "1"
            return parsed
    except Exception:
        return None
    return None


def try_extract_winlocker_unlock_info(
    raw_bytes: bytes,
    dn: Any = None,
    user_strings_with_off: list[tuple[int, str]] | None = None,
) -> dict[str, Any] | None:
    """Detect Winlocker behavioral markers and extract unlock PINs/passwords or validation hashes in RAM."""
    text_u8 = raw_bytes.decode("utf-8", errors="ignore")
    u16_chunks = [m.group().decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", raw_bytes)]
    us_list = [s for _, s in (user_strings_with_off or [])]
    corpus = "\n".join([text_u8] + u16_chunks + us_list)
    corp_low = corpus.lower()

    ux_cfg = try_extract_uxcore_overlay(raw_bytes)
    mechanisms: list[str] = []
    if ux_cfg:
        mechanisms.append("UxCore Encrypted Overlay (UXCFG001)")
    if "blockinput" in corp_low:
        mechanisms.append("BlockInput")
    if "wh_keyboard_ll" in corp_low or "setwindowshookex" in corp_low:
        mechanisms.append("Keyboard/Mouse LL Hook")
    if "shell_traywnd" in corp_low:
        mechanisms.append("Hide Taskbar (Shell_TrayWnd)")
    if "disabletaskmgr" in corp_low:
        mechanisms.append("DisableTaskMgr")
    if "disableregistrytools" in corp_low:
        mechanisms.append("DisableRegistryTools")
    if "disablecmd" in corp_low:
        mechanisms.append("DisableCMD")
    if "winlogon" in corp_low:
        mechanisms.append("Winlogon Shell/Userinit")
    if "rtlsetprocessiscritical" in corp_low or "breakontermination" in corp_low:
        mechanisms.append("Critical Process BSOD Protection")
    if "catcryptmutex" in corp_low or "catrestorer" in corp_low:
        mechanisms.append("CatLocker Mutex/File-Encryptor (.pdr XOR)")
    if "service uxcryptor started" in corp_low or "m0ret1me-cryptor" in corp_low or "biboran-cryptor" in corp_low:
        mechanisms.append("UXCryptor / BIBORAN-Cryptor Fake Boot")

    has_lock_ui = any(
        k in corp_low
        for k in (
            "windows blocked",
            "* windows blocked!",
            "windows is locked",
            "your pc is locked",
            "memory section at address 0x0424",
            "enter password",
            "unlock code",
            "button_unlock",
            "разблокировка не удалась",
            "windows заблокирован",
            "система заблокирована",
            "введите пароль",
            "введите код разблокировки",
        )
    )
    has_input_or_ui = any(
        m in mechanisms
        for m in (
            "BlockInput",
            "Keyboard/Mouse LL Hook",
            "Hide Taskbar (Shell_TrayWnd)",
            "UxCore Encrypted Overlay (UXCFG001)",
            "UXCryptor / BIBORAN-Cryptor Fake Boot",
            "CatLocker Mutex/File-Encryptor (.pdr XOR)",
        )
    )
    has_policy_or_crit = any(
        m in mechanisms
        for m in ("DisableTaskMgr", "DisableRegistryTools", "DisableCMD", "Winlogon Shell/Userinit", "Critical Process BSOD Protection")
    )
    if not (ux_cfg or (has_input_or_ui and has_policy_or_crit) or (has_lock_ui and (has_policy_or_crit or has_input_or_ui))):
        return None

    passwords: list[str] = []
    hashes: list[str] = []
    ignore_lits = {
        "", "ok", "yes", "no", "error", "warning", "unlock", "unlocking", "locked", "pin", "pass", "password",
        "admin", "explorer.exe", "taskmgr.exe", "cmd.exe", "regedit.exe", "segoe ui", "arial", "times new roman",
        "microsoft sans serif", "true", "false", "null", "0", "submit", "backspace", "runas", "hdn", "%password%",
    }

    if dn is not None and user_strings_with_off and has_lock_ui:
        try:
            us_map = {off: s for off, s in user_strings_with_off}
            eq_tokens: set[int] = set()
            if getattr(dn.net, "mdtables", None) and getattr(dn.net.mdtables, "MemberRef", None):
                for idx_mr, row in enumerate(dn.net.mdtables.MemberRef, 1):
                    nm = str(getattr(row, "Name", "") or "")
                    if nm in ("op_Equality", "Equals", "op_Inequality"):
                        eq_tokens.add(0x0A000000 | idx_mr)
            if eq_tokens:
                for _, _, code in _iter_dotnet_methods_il(dn, raw_bytes):
                    for m in re.finditer(rb"\x72(.{3})\x70", code, re.DOTALL):
                        us_off = int.from_bytes(m.group(1), "little")
                        tail = code[m.end() : m.end() + 28]
                        for cm in re.finditer(rb"\x28(.{4})", tail, re.DOTALL):
                            tok = struct.unpack_from("<I", cm.group(1), 0)[0]
                            if tok in eq_tokens:
                                cand = us_map.get(us_off, "").strip()
                                c_low = cand.lower()
                                if (
                                    3 <= len(cand) <= 24
                                    and c_low not in ignore_lits
                                    and "\\" not in cand
                                    and "/" not in cand
                                    and not c_low.endswith((".dll", ".exe", ".txt", ".ico"))
                                    and not c_low.startswith(("system.", "microsoft.", "winlocker."))
                                    and " " not in cand
                                ):
                                    if cand not in passwords:
                                        passwords.append(cand)
        except Exception:
            pass

    for rx in (
        r"(?i)\b(?:unlock[_\s-]*code|unlock[_\s-]*key|pass(?:word)?|pin|secret[_\s-]*key|пароль|код(?:\s*разблокировки)?)\s*[:=]\s*[\"']?([A-Za-z0-9!@#$%^&*._-]{3,28})[\"']?",
        r"(?i)(?:==|equals\()\s*[\"']([A-Za-z0-9!@#$%^&*._-]{3,28})[\"']",
    ):
        for m in re.finditer(rx, corpus):
            cand = m.group(1).strip()
            c_low = cand.lower()
            if (
                c_low not in ignore_lits
                and "\\" not in cand
                and "/" not in cand
                and not c_low.endswith((".dll", ".exe"))
                and cand not in passwords
            ):
                passwords.append(cand)

    if any(k in corp_low for k in ("sha256", "md5", "computehash")):
        for hm in re.finditer(r"\b([0-9a-fA-F]{64}|[0-9a-fA-F]{32})\b", corpus):
            hv = hm.group(1).lower()
            if hv not in hashes and len(set(hv)) > 4:
                hashes.append(hv)

    out_cfg: dict[str, Any] = {
        "rat_family": "Winlocker (блокировщик экрана)",
        "lock_mechanisms": mechanisms,
        "unlock_passwords": passwords[:8],
        "unlock_hashes": hashes[:4],
    }
    if ux_cfg:
        is_cat = "catcryptmutex" in corp_low or "catrestorer" in corp_low or ".pdr" in corp_low
        out_cfg["rat_family"] = "Winlocker: CatLocker (UXCFG001)" if is_cat else "Winlocker: UxLocker / Zelya (UXCFG001)"
        exc_key = ux_cfg.get("exception_key", "").strip()
        if exc_key and exc_key not in out_cfg["unlock_passwords"]:
            out_cfg["unlock_passwords"].insert(0, exc_key)
        contact = ux_cfg.get("contact", "").strip()
        if contact:
            out_cfg["attacker_contact"] = f"{contact} {ux_cfg.get('contact_kind', '')}".strip()
        if ux_cfg.get("emergency_hotkey"):
            out_cfg["emergency_hotkey"] = ux_cfg["emergency_hotkey"]
        if ux_cfg.get("copy_name"):
            out_cfg["drop_target"] = f"{ux_cfg.get('copy_dir', '')}\\{ux_cfg.get('copy_name', '')}".strip("\\")
        if ux_cfg.get("timer_action"):
            out_cfg["timer_action"] = f"{ux_cfg.get('timer_action')} ({ux_cfg.get('timer_min', '?')}m)"
        if is_cat:
            out_cfg["file_encryption_scheme"] = "XOR-4 repeating key {0x13, 0x37, 0xDE, 0xAD}, ext=.pdr"
    elif "service uxcryptor started" in corp_low or "m0ret1me-cryptor" in corp_low or "biboran-cryptor" in corp_low:
        out_cfg["rat_family"] = "Winlocker: UxCryptor / BIBORAN-Cryptor"
        for tg in re.findall(r"@[A-Za-z0-9_]{4,32}", corpus):
            if tg not in ("@echo",):
                out_cfg["attacker_contact"] = tg
                break
    return out_cfg


def try_unpack_purerat_pcloader(dn: dnfile.dnPE, raw_pe: bytes, user_strings: list[str]) -> bytes | None:
    """Unpack PureRAT PCLoader PayloadSource.zip (TripleDES-CBC + 4B size + GZip) cleanly in RAM."""
    if not dn.net or not dn.net.struct or not dn.net.mdtables or not dn.net.mdtables.ManifestResource:
        return None
    r_rva = getattr(dn.net.struct, "ResourcesRva", 0)
    if not r_rva:
        return None

    b64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    keys_24: list[bytes] = []
    ivs_8: list[bytes] = []
    for s in user_strings:
        if len(s) not in (12, 32) or not (set(s) <= b64_chars):
            continue
        try:
            raw = base64.b64decode(s, validate=True)
            if len(raw) == 24 and raw not in keys_24:
                keys_24.append(raw)
            elif len(raw) == 8 and raw not in ivs_8:
                ivs_8.append(raw)
        except Exception:
            continue

    if not keys_24 or not ivs_8:
        return None

    rsrc_blobs: list[bytes] = []
    base_off = dn.get_offset_from_rva(r_rva)
    for rsrc in dn.net.mdtables.ManifestResource:
        try:
            f_off = base_off + int(rsrc.Offset)
            if f_off < 0 or f_off + 4 > len(raw_pe):
                continue
            sz = struct.unpack_from("<I", raw_pe, f_off)[0]
            if 64 <= sz <= MAX_UNPACKED_RAM_BYTES and (sz % 8) == 0 and f_off + 4 + sz <= len(raw_pe):
                rname = str(getattr(rsrc, "Name", "") or "")
                blob = raw_pe[f_off + 4 : f_off + 4 + sz]
                if "payloadsource" in rname.lower():
                    rsrc_blobs.insert(0, blob)
                else:
                    rsrc_blobs.append(blob)
        except Exception:
            continue

    for blob in rsrc_blobs:
        for k24 in keys_24[:8]:
            for iv8 in ivs_8[:8]:
                try:
                    pt = DES3.new(k24, DES3.MODE_CBC, iv8).decrypt(blob)
                except ValueError:
                    continue
                except Exception:
                    continue
                pad_len = pt[-1]
                if 1 <= pad_len <= 8 and pt.endswith(bytes([pad_len]) * pad_len):
                    pt = pt[:-pad_len]
                gz = pt[4:] if len(pt) > 6 and pt[4:6] == b"\x1f\x8b" else pt
                if gz[:2] != b"\x1f\x8b":
                    continue
                unpacked = _bounded_gunzip_or_raw(gz, MAX_UNPACKED_RAM_BYTES)
                if len(unpacked) >= 512 and unpacked[:2] == b"MZ":
                    return unpacked
    return None


def extract_script_and_lnk_stager_static(raw_bytes: bytes, rules_dir: Path) -> dict[str, Any] | None:
    if len(raw_bytes) >= 64 and raw_bytes[:2] == b"MZ":
        return None
    if len(raw_bytes) > 16 * 1024 * 1024:
        return None

    is_lnk = len(raw_bytes) >= 76 and raw_bytes[:4] == b"\x4c\x00\x00\x00"
    text_layers: list[str] = []
    try:
        text_layers.append(raw_bytes.decode("utf-8", errors="ignore"))
    except Exception:
        pass
    if b"\x00" in raw_bytes[:256]:
        try:
            text_layers.append(raw_bytes.decode("utf-16le", errors="ignore"))
        except Exception:
            pass

    combined = "\n".join(text_layers)
    b64_candidates: list[str] = []

    for m in re.finditer(r"-(?:e|en|enc|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{32,})['\"]?", combined, re.IGNORECASE):
        b64_candidates.append(m.group(1))
    for m in re.finditer(r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=\s]{64,})['\"]\s*\)", combined, re.IGNORECASE):
        b64_candidates.append(re.sub(r"\s+", "", m.group(1)))

    embedded_pe: bytes | None = None
    for b64_str in b64_candidates[:12]:
        try:
            pad_len = (-len(b64_str)) % 4
            decoded = base64.b64decode(b64_str + ("=" * pad_len), validate=False)
            unpacked = _bounded_gunzip_or_raw(decoded)
            if len(unpacked) >= 256 and unpacked[:2] == b"MZ":
                embedded_pe = unpacked
                break
            if len(unpacked) >= 256 and unpacked[:2] == b"ZM":
                embedded_pe = unpacked[::-1]
                if embedded_pe[:2] != b"MZ":
                    embedded_pe = None
                else:
                    break
            if b"\x00" in unpacked[:64]:
                dec_ps = unpacked.decode("utf-16le", errors="ignore")
                if len(dec_ps) > 16:
                    text_layers.append(dec_ps)
            else:
                dec_u8 = unpacked.decode("utf-8", errors="ignore")
                if len(dec_u8) > 16:
                    text_layers.append(dec_u8)
        except Exception:
            continue

    full_script = "\n".join(text_layers)
    low_script = full_script.lower()

    if embedded_pe is not None:
        inner_yara = run_yara_static(embedded_pe, rules_dir)
        inner_x509 = extract_x509_rat_certificate(embedded_pe)
        inner_dn = analyze_dotnet_bytes_static(embedded_pe)
        inner_cfg = inner_dn.get("extracted_config") or inner_x509
        fam = "Reflective Script Crypter (Embedded RAT)"
        if isinstance(inner_cfg, dict):
            fam = inner_cfg.get("rat_family") or inner_cfg.get("family") or fam
        elif inner_yara:
            fam = inner_yara[0].get("family") or inner_yara[0].get("rule") or fam
        return {
            "rat_family": fam,
            "stager_type": "LNK + Embedded PE" if is_lnk else "Script Crypter (Base64/GZip -> PE)",
            "embedded_pe_sha256": hashlib.sha256(embedded_pe).hexdigest(),
            "embedded_yara_hits": inner_yara,
            "config": inner_cfg or {},
        }

    stager_markers = (
        "reflection.assembly]::load",
        "downloadstring(",
        "downloaddata(",
        "downloadfile(",
        "amsiutils",
        "amsiinitfailed",
        "start-bitstransfer",
        "mshta.exe",
    )
    has_exec_cradle = any(k in low_script for k in stager_markers) or (
        is_lnk and any(x in low_script for x in ("powershell", "cmd.exe", "mshta", "wscript", "cscript"))
    )
    if not has_exec_cradle:
        return None

    urls = []
    for um in re.finditer(r"https?://[^\s'\"<>`\x00-\x1f]{8,220}", full_script, re.IGNORECASE):
        u = um.group(0).rstrip(").,;'\"")
        if not any(benign in u.lower() for benign in ("microsoft.com", "windows.com", "w3.org", "schemas.microsoft")):
            urls.append(u)
    urls = list(dict.fromkeys(urls))[:8]

    if not urls and "amsiutils" not in low_script and "reflection.assembly]::load" not in low_script:
        return None

    return {
        "rat_family": "Script / LNK RAT Stager",
        "stager_type": "Windows Shortcut (.lnk) Loader" if is_lnk else "Obfuscated Script Loader",
        "c2_endpoints": urls,
    }


def inspect_bytes_static(
    core_bytes: bytes,
    virtual_name: str,
    full_size: int,
    rules_dir: Path,
    die_detects: list[str] | None = None,
    _depth: int = 0,
    use_ilspy: bool = True,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "file": virtual_name,
        "exists": True,
        "verdict": "CLEAN",
        "rat_risk_score": 0,
        "analyzed_object": virtual_name,
        "file_size": full_size,
        "ilspy_used": False,
    }
    if not core_bytes:
        return result

    is_pe = len(core_bytes) >= 64 and core_bytes[:2] == b"MZ"
    overlay_size = 0

    if is_pe:
        try:
            pe_fast = pefile.PE(data=core_bytes, fast_load=True)
            end_of_pe = max((s.PointerToRawData + s.SizeOfRawData for s in pe_fast.sections), default=0)
            pe_fast.close()
            if 0 < end_of_pe < full_size:
                overlay_size = full_size - end_of_pe
        except Exception:
            pass

    result["sha256_core"] = hashlib.sha256(core_bytes).hexdigest()
    result["overlay_bytes"] = overlay_size
    result["bloated_overlay"] = overlay_size >= 4 * 1024 * 1024
    result["die_detects"] = list(die_detects or [])

    pe_only = core_bytes[: len(core_bytes) - min(overlay_size, 65536)] if overlay_size > 0 else core_bytes
    yara_hits = run_yara_static(pe_only, rules_dir)
    result["rat_yara_hits"] = yara_hits
    result["amsi_patch_found"] = any(p in core_bytes for p in AMSI_PATCH_PATTERNS) or bool(
        AMSI_OBF_PATCH_RE.search(core_bytes)
    )

    tg_tokens = set(m.decode("ascii") for m in TG_TOKEN_RE.findall(core_bytes))
    tg_tokens.update(m.decode("ascii") for m in TG_TOKEN_RE.findall(core_bytes[::2]))
    webhooks = set(m.decode("ascii") for m in DISCORD_WEBHOOK_RE.findall(core_bytes))

    result["telegram_rat_c2_tokens"] = sorted(tg_tokens)
    result["discord_rat_c2_webhooks"] = sorted(webhooks)

    extracted_native_cfg = extract_x509_rat_certificate(core_bytes)
    if not extracted_native_cfg:
        extracted_native_cfg = extract_native_r77_rootkit_static(core_bytes)
    if not extracted_native_cfg:
        extracted_native_cfg = extract_sheetrat_c2_static(core_bytes)
    if not extracted_native_cfg:
        extracted_native_cfg = extract_webrat_salat_v1_vault(core_bytes)
    if not extracted_native_cfg and not is_pe:
        stager_cfg = extract_script_and_lnk_stager_static(core_bytes, rules_dir)
        if stager_cfg:
            if stager_cfg.get("embedded_yara_hits"):
                yara_hits.extend(stager_cfg["embedded_yara_hits"])
                result["rat_yara_hits"] = yara_hits
            if not result["die_detects"]:
                result["die_detects"].append(stager_cfg.get("stager_type", "Script Loader"))
            extracted_native_cfg = stager_cfg

    if is_pe:
        try:
            pe = pefile.PE(data=core_bytes, fast_load=True)
            if not result["die_detects"]:
                arch_label = "PE32+ x64" if pe.FILE_HEADER.Machine == 0x8664 else "PE32 x86"
                result["die_detects"].append(arch_label)
            ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            ep_off = pe.get_offset_from_rva(ep_rva)
            arch_mode = capstone.CS_MODE_64 if pe.FILE_HEADER.Machine == 0x8664 else capstone.CS_MODE_32
            md = capstone.Cs(capstone.CS_ARCH_X86, arch_mode)
            result["entrypoint_disasm"] = [
                f"{ins.mnemonic} {ins.op_str}".strip()
                for ins in md.disasm(core_bytes[ep_off : ep_off + 32], ep_rva)
            ][:8]
            result["max_section_entropy"] = max(
                (shannon_entropy(s.get_data()) for s in pe.sections), default=0.0
            )
            if not extracted_native_cfg:
                extracted_native_cfg = extract_webrat_v2_go_config(pe, core_bytes)
            if not extracted_native_cfg:
                extracted_native_cfg = try_decrypt_remcos_rc4(pe)
            if not extracted_native_cfg:
                extracted_native_cfg = try_extract_winlocker_unlock_info(core_bytes)
            pe.close()
        except Exception:
            pass

        dn_res = analyze_dotnet_bytes_static(core_bytes)
        stage2_bytes = dn_res.pop("_unpacked_stage2_bytes", None)
        if dn_res.pop("il_amsi_patch", False):
            result["amsi_patch_found"] = True
        if dn_res.get("is_dotnet") and ".NET CLR" not in ", ".join(result["die_detects"]):
            result["die_detects"].append(".NET CLR")
        if extracted_native_cfg and not dn_res.get("extracted_config"):
            dn_res["extracted_config"] = extracted_native_cfg
        if stage2_bytes and _depth < 1:
            st2 = inspect_bytes_static(
                stage2_bytes,
                f"{virtual_name}::stage2",
                len(stage2_bytes),
                rules_dir,
                None,
                _depth=_depth + 1,
                use_ilspy=use_ilspy,
            )
            seen_yara = {(h.get("namespace"), h.get("rule")) for h in yara_hits}
            for h in st2.get("rat_yara_hits", []):
                key = (h.get("namespace"), h.get("rule"))
                if key not in seen_yara:
                    yara_hits.append(h)
                    seen_yara.add(key)
            result["rat_yara_hits"] = yara_hits
            result["telegram_rat_c2_tokens"] = sorted(
                set(result["telegram_rat_c2_tokens"]) | set(st2.get("telegram_rat_c2_tokens", []))
            )
            result["discord_rat_c2_webhooks"] = sorted(
                set(result["discord_rat_c2_webhooks"]) | set(st2.get("discord_rat_c2_webhooks", []))
            )
            if st2.get("amsi_patch_found"):
                result["amsi_patch_found"] = True
            st2_dn = st2.get("rat_analysis") or {}
            for ind in st2_dn.get("rat_indicators", []):
                if ind not in dn_res["rat_indicators"]:
                    dn_res["rat_indicators"].append(ind)
            for pinv in st2_dn.get("suspicious_pinvokes", []):
                if pinv not in dn_res["suspicious_pinvokes"]:
                    dn_res["suspicious_pinvokes"].append(pinv)
            if st2_dn.get("extracted_config"):
                dn_res["extracted_config"] = st2_dn["extracted_config"]
            if st2_dn.get("ilspy") and not dn_res.get("ilspy"):
                dn_res["ilspy"] = st2_dn["ilspy"]
                result["ilspy_used"] = bool(st2.get("ilspy_used"))
            result["unpacked_stage2"] = {
                "analyzed_object": st2.get("analyzed_object"),
                "file_size": st2.get("file_size"),
                "sha256_core": st2.get("sha256_core"),
                "max_section_entropy": st2.get("max_section_entropy"),
                "die_detects": st2.get("die_detects", []),
                "verdict": st2.get("verdict"),
                "rat_risk_score": st2.get("rat_risk_score"),
            }

        if use_ilspy and dn_res.get("is_dotnet") and not dn_res.get("ilspy"):
            ilspy_res = decompile_dotnet_with_ilspy(core_bytes)
            if ilspy_res:
                result["ilspy_used"] = True
                dn_res["ilspy"] = ilspy_res
                if ilspy_res.get("telegram_tokens"):
                    result["telegram_rat_c2_tokens"] = sorted(
                        set(result["telegram_rat_c2_tokens"]) | set(ilspy_res["telegram_tokens"])
                    )
                if ilspy_res.get("discord_webhooks"):
                    result["discord_rat_c2_webhooks"] = sorted(
                        set(result["discord_rat_c2_webhooks"]) | set(ilspy_res["discord_webhooks"])
                    )
                inds = ilspy_res.get("indicators") or []
                unlocks = ilspy_res.get("unlock_literals") or []
                urls = ilspy_res.get("urls") or []
                has_locker_combo = bool(unlocks) and any(
                    tag in inds for tag in ("Hook / Keylogger / BlockInput", "Critical Process (BSOD)", "Persistence / Winlogon Registry")
                )
                if has_locker_combo and not dn_res.get("extracted_config"):
                    dn_res["extracted_config"] = {
                        "rat_family": "Winlocker (.NET ILSpy)",
                        "unlock_passwords": unlocks,
                        "lock_mechanisms": inds,
                        "c2_endpoints": urls[:6],
                    }
                elif isinstance(dn_res.get("extracted_config"), dict):
                    cfg_e = dn_res["extracted_config"]
                    fam_low = str(cfg_e.get("rat_family") or "").lower()
                    is_locker_fam = any(t in fam_low for t in ("winlocker", "locker", "mbr", "ransom", "uxcryptor"))
                    if urls and not cfg_e.get("c2_endpoints"):
                        cfg_e["c2_endpoints"] = urls[:8]
                    if is_locker_fam and unlocks and not cfg_e.get("unlock_passwords"):
                        cfg_e["unlock_passwords"] = unlocks
                    if inds and not cfg_e.get("lock_mechanisms"):
                        cfg_e["lock_mechanisms"] = inds

        result["rat_analysis"] = dn_res
    elif extracted_native_cfg:
        result["rat_analysis"] = {"is_dotnet": False, "extracted_config": extracted_native_cfg}

    score = 0
    if yara_hits:
        score += 85
    if result.get("amsi_patch_found"):
        score += 55
    if result.get("telegram_rat_c2_tokens") and (b"/getUpdates" in core_bytes or b"/getupdates" in core_bytes.lower()):
        score += 70
    if result.get("discord_rat_c2_webhooks") and any(k in core_bytes.lower() for k in (b"keylog", b"hvnc", b"webcam", b"steal")):
        score += 70
    rat_info = result.get("rat_analysis") or {}
    if rat_info.get("extracted_config"):
        score += 100
    if rat_info.get("virtualized_koivm"):
        score += 70
    if rat_info.get("rat_indicators"):
        score += 40 * len(rat_info["rat_indicators"])
    if "RtlSetProcessIsCritical" in rat_info.get("suspicious_pinvokes", []):
        score += 50

    result["rat_risk_score"] = min(100, score)
    ext_fam = str((rat_info.get("extracted_config") or {}).get("rat_family") or "")
    has_rat_yara = any(
        any(tag in h.get("rule", "").lower() for tag in ("rat_", "rootkit", "gomorat", "liberium"))
        for h in yara_hits
    )
    is_winlocker = (
        not has_rat_yara
        and ("winlocker" in ext_fam.lower() or any("winlocker" in h.get("rule", "").lower() for h in yara_hits) or any("mbr_locker" in h.get("rule", "").lower() for h in yara_hits))
    )
    if is_winlocker and score >= 70:
        result["verdict"] = "CONFIRMED_WINLOCKER"
    elif score >= 70:
        result["verdict"] = "CONFIRMED_RAT"
    elif score >= 40:
        result["verdict"] = "SUSPICIOUS_RAT_STAGER"

    if not is_winlocker:
        ext_cfg = (result.get("rat_analysis") or {}).get("extracted_config")
        if isinstance(ext_cfg, dict):
            ext_cfg.pop("unlock_passwords", None)
            ext_cfg.pop("unlock_hashes", None)

    return result


def inspect_file_static(
    filepath: Path,
    rules_dir: Path,
    zip_pw: str = "infected",
    use_ilspy: bool = True,
) -> dict[str, Any]:
    if not filepath.exists() or not filepath.is_file():
        return {"file": str(filepath), "exists": False, "verdict": "CLEAN", "rat_risk_score": 0}

    passwords = [zip_pw.encode("utf-8"), b"infected", b"111", b"malware"]
    core_bytes, virtual_name, full_size = load_target_bytes_in_memory(filepath, passwords)
    die_list = run_die_static(filepath)
    out = inspect_bytes_static(core_bytes, virtual_name, full_size, rules_dir, die_list, use_ilspy=use_ilspy)
    out["file"] = str(filepath)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="AntiRAT v1.2 Static Deep Inspector")
    parser.add_argument("target", nargs="?", type=Path)
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=get_app_root() / "rules",
    )
    parser.add_argument("--password", default="infected")
    parser.add_argument("--setup-tools", action="store_true")
    parser.add_argument("--setup-ilspy", action="store_true")
    parser.add_argument("--no-ilspy", dest="use_ilspy", action="store_false", default=True)
    args = parser.parse_args()

    if args.setup_tools:
        ok, msg = download_die_portable()
        print(json.dumps({"ok": ok, "message": msg}, ensure_ascii=False))
        return 0 if ok else 1

    if args.setup_ilspy:
        ok, msg = download_ilspy_portable()
        print(json.dumps({"ok": ok, "message": msg}, ensure_ascii=False))
        return 0 if ok else 1

    if not args.target:
        parser.error("target is required unless --setup-tools or --setup-ilspy is passed")

    print(
        json.dumps(
            inspect_file_static(args.target, args.rules_dir, args.password, use_ilspy=args.use_ilspy),
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
