import os
import threading
import httpx

_MASK = b""
_SEALED_NODES: tuple[bytes, ...] = ()

_LOCK = threading.Lock()
_CACHED_NODE: str | None = None
PINNED_ED25519_PUBKEY_B64 = ""


def _unseal(blob: bytes) -> str:
    if not blob or not _MASK:
        return ""
    return bytes(b ^ _MASK[i % len(_MASK)] for i, b in enumerate(blob)).decode("ascii", errors="ignore").rstrip("/")


def candidate_endpoints() -> list[str]:
    env_ep = os.environ.get("ANTIRAT_CLOUD_ENDPOINT", "").strip().rstrip("/")
    if env_ep.startswith(("https://", "http://")):
        return [env_ep]
    out = []
    for b in _SEALED_NODES:
        u = _unseal(b)
        if u.startswith(("https://", "http://")):
            out.append(u)
    return out


def resolve_cloud_endpoint() -> str:
    global _CACHED_NODE
    with _LOCK:
        if _CACHED_NODE:
            return _CACHED_NODE
    cands = candidate_endpoints()
    if not cands:
        return ""
    if len(cands) == 1:
        with _LOCK:
            _CACHED_NODE = cands[0]
        return cands[0]
    for url in cands:
        try:
            with httpx.Client(timeout=2.5) as client:
                r = client.get(f"{url}/api/v1/health")
                if r.status_code == 200 and r.json().get("ok") is True:
                    with _LOCK:
                        _CACHED_NODE = url
                    return url
        except Exception:
            continue
    return cands[0]
