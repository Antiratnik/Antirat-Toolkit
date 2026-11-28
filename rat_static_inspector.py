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
import struct
import subprocess
import sys
import urllib.request
import zipfile
import zlib
from pathlib import Path
from typing import Any

import capstone
import dnfile
import pefile
import yara
from Crypto.Cipher import AES, ARC4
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
]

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


def download_die_portable(dest_dir: Path | None = None) -> tuple[bool, str]:
    target_root = dest_dir or (get_app_root() / "tools" / "die")
    diec_bin = target_root / "diec.exe"
    if diec_bin.is_file():
        return True, f"Detect It Easy уже установлен ({diec_bin})"

    api_url = "https://api.github.com/repos/horsicq/DIE-engine/releases/latest"
    try:
        req = urllib.request.Request(api_url, headers={"User-Agent": "AntiRAT/1.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            rel = json.loads(resp.read().decode("utf-8"))

        dl_url = ""
        for asset in rel.get("assets", []):
            name = str(asset.get("name", "")).lower()
            if "win64_portable" in name and name.endswith(".zip"):
                dl_url = str(asset.get("browser_download_url", ""))
                break
        if not dl_url or not dl_url.startswith("https://"):
            return False, "Не найден портативный пакет die_win64_portable в релизах GitHub."

        zreq = urllib.request.Request(dl_url, headers={"User-Agent": "AntiRAT/1.0"})
        with urllib.request.urlopen(zreq, timeout=60) as zresp:
            zbytes = zresp.read(96 * 1024 * 1024 + 1)
        if len(zbytes) > 96 * 1024 * 1024:
            return False, "Превышен допустимый размер архива DIE."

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


def decrypt_quarantine_arq2_in_memory(quar_bytes: bytes) -> bytes:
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


def load_target_bytes_in_memory(filepath: Path, zip_passwords: list[bytes]) -> tuple[bytes, str, int]:
    if filepath.suffix.lower() == ".zip":
        zip_disk_sz = filepath.stat().st_size
        if zip_disk_sz > MAX_ZIP_ARCHIVE_BYTES:
            raise RuntimeError("Архив превышает лимит 128 МБ для безопасного разбора в ОЗУ")
        return unpack_zip_buffer_in_memory(filepath.read_bytes(), filepath.name, zip_passwords)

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


def run_yara_static(data: bytes, rules_dir: Path) -> list[dict[str, str]]:
    rule_files: dict[str, str] = {}
    if rules_dir.exists():
        for p in sorted(rules_dir.glob("*.yar")):
            rule_files[p.stem] = str(p)

    hits: list[dict[str, str]] = []
    for ns, rpath in rule_files.items():
        try:
            compiled = yara.compile(filepath=rpath)
            for m in compiled.match(data=data):
                fam = m.meta.get("threat_name") or m.meta.get("malware_family") or m.rule
                hits.append({"namespace": ns, "rule": m.rule, "family": str(fam)})
        except Exception:
            continue
    return hits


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

    user_strings: list[str] = []
    try:
        us = dn.net.user_strings
        if us:
            offset = 1
            raw_us = us.get_data_at_offset(0, us.sizeof())
            while offset < len(raw_us):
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
                except Exception:
                    pass
                offset = end
    except Exception:
        pass

    custom_salts: list[bytes] = []
    try:
        if dn.net.mdtables.FieldRVA:
            for row in dn.net.mdtables.FieldRVA:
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
    }
    for us_str in user_strings:
        for needle, desc in markers.items():
            if needle.lower() in us_str.lower() and desc not in info["rat_indicators"]:
                info["rat_indicators"].append(desc)

    cfg = try_decrypt_xworm_config(user_strings)
    if not cfg:
        cfg = try_decrypt_async_quasar_pulsar_liberium_config(user_strings, custom_salts)
    if cfg:
        info["extracted_config"] = cfg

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
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "file": virtual_name,
        "exists": True,
        "verdict": "CLEAN",
        "rat_risk_score": 0,
        "analyzed_object": virtual_name,
        "file_size": full_size,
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
    result["amsi_patch_found"] = any(p in core_bytes for p in AMSI_PATCH_PATTERNS)

    tg_tokens = set(m.decode("ascii") for m in TG_TOKEN_RE.findall(core_bytes))
    tg_tokens.update(m.decode("ascii") for m in TG_TOKEN_RE.findall(core_bytes[::2]))
    webhooks = set(m.decode("ascii") for m in DISCORD_WEBHOOK_RE.findall(core_bytes))

    result["telegram_rat_c2_tokens"] = sorted(tg_tokens)
    result["discord_rat_c2_webhooks"] = sorted(webhooks)

    extracted_native_cfg = extract_x509_rat_certificate(core_bytes)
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
            pe.close()
        except Exception:
            pass

        dn_res = analyze_dotnet_bytes_static(core_bytes)
        if dn_res.get("is_dotnet") and ".NET CLR" not in ", ".join(result["die_detects"]):
            result["die_detects"].append(".NET CLR")
        if extracted_native_cfg and not dn_res.get("extracted_config"):
            dn_res["extracted_config"] = extracted_native_cfg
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
    if score >= 70:
        result["verdict"] = "CONFIRMED_RAT"
    elif score >= 40:
        result["verdict"] = "SUSPICIOUS_RAT_STAGER"

    return result


def inspect_file_static(filepath: Path, rules_dir: Path, zip_pw: str = "infected") -> dict[str, Any]:
    if not filepath.exists() or not filepath.is_file():
        return {"file": str(filepath), "exists": False, "verdict": "CLEAN", "rat_risk_score": 0}

    passwords = [zip_pw.encode("utf-8"), b"infected", b"111", b"malware"]
    core_bytes, virtual_name, full_size = load_target_bytes_in_memory(filepath, passwords)
    die_list = run_die_static(filepath)
    out = inspect_bytes_static(core_bytes, virtual_name, full_size, rules_dir, die_list)
    out["file"] = str(filepath)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="AntiRAT v1.0 Static Deep Inspector")
    parser.add_argument("target", nargs="?", type=Path)
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=get_app_root() / "rules",
    )
    parser.add_argument("--password", default="infected")
    parser.add_argument("--setup-tools", action="store_true")
    args = parser.parse_args()

    if args.setup_tools:
        ok, msg = download_die_portable()
        print(json.dumps({"ok": ok, "message": msg}, ensure_ascii=False))
        return 0 if ok else 1

    if not args.target:
        parser.error("target is required unless --setup-tools is passed")

    print(json.dumps(inspect_file_static(args.target, args.rules_dir, args.password), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
