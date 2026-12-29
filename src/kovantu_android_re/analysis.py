"""Análise estática expandida (Python puro, somente leitura).

Complementa core.py: URLs, risco de permissões, classes/strings do DEX
(parse real das tabelas), inventários, SDKs conhecidos, entropia,
obfuscação, diff entre APKs e leitura de fluxos mitm exportados.
Nenhuma função aqui escreve, acessa rede ou executa subprocesso.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import struct
from collections import Counter
from pathlib import Path

from .core import _read_members, _strings, manifest_scan

URL_RX = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}")
IP_RX = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")

# Permissões perigosas (nível dangerous do Android) -> por que importa.
DANGEROUS_PERMS = {
    "android.permission.READ_SMS": "lê SMS (códigos de verificação)",
    "android.permission.RECEIVE_SMS": "intercepta SMS recebido",
    "android.permission.SEND_SMS": "envia SMS (custo/fraude)",
    "android.permission.READ_CONTACTS": "lê contatos",
    "android.permission.ACCESS_FINE_LOCATION": "localização precisa",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "localização em segundo plano",
    "android.permission.RECORD_AUDIO": "microfone",
    "android.permission.CAMERA": "câmera",
    "android.permission.READ_CALL_LOG": "histórico de chamadas",
    "android.permission.CALL_PHONE": "liga sem confirmar",
    "android.permission.READ_EXTERNAL_STORAGE": "arquivos do aparelho",
    "android.permission.WRITE_EXTERNAL_STORAGE": "escreve arquivos do aparelho",
    "android.permission.SYSTEM_ALERT_WINDOW": "desenha sobre outros apps (overlay)",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "acessibilidade (lê tela e toca)",
    "android.permission.REQUEST_INSTALL_PACKAGES": "instala outros APKs",
    "android.permission.QUERY_ALL_PACKAGES": "enxerga todos os apps instalados",
    "android.permission.BODY_SENSORS": "sensores corporais/saúde",
    "android.permission.READ_PHONE_STATE": "identificadores do telefone",
}

SDK_MARKERS = {
    "firebase": [b"firebase", b"google-services"],
    "crashlytics": [b"crashlytics"],
    "appsflyer": [b"appsflyer"],
    "adjust": [b"adjust.com", b"AdjustSdk"],
    "facebook_sdk": [b"facebook.com", b"com.facebook"],
    "admob": [b"admob", b"googleads"],
    "unity_ads": [b"unityads", b"UnityAds"],
    "onesignal": [b"onesignal"],
    "sentry": [b"sentry.io", b"io.sentry"],
    "mixpanel": [b"mixpanel"],
    "amplitude": [b"amplitude"],
    "branch": [b"branch.io", b"io.branch"],
    "flutter": [b"flutter", b"libflutter"],
    "react_native": [b"reactnative", b"libhermes"],
    "xamarin": [b"xamarin", b"libmonodroid"],
    "unity_engine": [b"libunity", b"UnityPlayer"],
    "godot": [b"godot", b"libgodot"],
}

MAGICS = [
    (b"\x7fELF", "ELF"), (b"dex\n", "DEX"), (b"PK\x03\x04", "ZIP"),
    (b"\x89PNG", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"),
    (b"%PDF", "PDF"), (b"OggS", "OGG"), (b"ID3", "MP3"),
    (b"\x00asm", "WASM"), (b"SQLite format 3", "SQLite"),
]


def urls_scan(path: str, limit: int = 200) -> dict:
    urls, ips = set(), set()
    for data in _read_members(path).values():
        for m in URL_RX.finditer(data):
            urls.add(m.group().decode("ascii", "replace").rstrip(".,)\"'"))
        for m in IP_RX.finditer(data):
            ips.add(m.group().decode())
    return {"urls": sorted(urls)[:limit], "url_count": len(urls),
            "ips": sorted(ips)[:limit], "ip_count": len(ips)}


def permissions_risk(path: str) -> dict:
    perms = manifest_scan(path)["permissions"]
    risky = [{"permission": p, "why": DANGEROUS_PERMS[p]}
             for p in perms if p in DANGEROUS_PERMS]
    return {"total": len(perms), "dangerous": risky,
            "dangerous_count": len(risky),
            "verdict": ("revisar: permissões sensíveis presentes" if risky
                        else "sem permissões sensíveis conhecidas")}


def _dex_strings(data: bytes) -> list[str] | None:
    """Parse real da tabela string_ids do DEX (ULEB128 + MUTF-8)."""
    if len(data) < 112 or not data.startswith(b"dex\n"):
        return None
    try:
        size, off = struct.unpack_from("<II", data, 56)
        out = []
        for i in range(size):
            (soff,) = struct.unpack_from("<I", data, off + 4 * i)
            pos, shift = soff, 0
            while True:  # comprimento ULEB128
                byte = data[pos]; pos += 1
                if not byte & 0x80:
                    break
                shift += 7
                if shift > 28:
                    raise ValueError("uleb128")
            end = data.index(b"\x00", pos)
            out.append(data[pos:end].decode("utf-8", "replace"))
        return out
    except (struct.error, ValueError, IndexError):
        return None


def dex_strings(path: str, query: str = "", limit: int = 200) -> dict:
    out, parsed = [], False
    for name, data in _read_members(path).items():
        if not name.endswith(".dex"):
            continue
        strings = _dex_strings(data)
        if strings is None:
            strings = [s for _, s in _strings(data)]
        else:
            parsed = True
        for s in strings:
            if query.lower() in s.lower():
                out.append({"member": name, "string": s[:300]})
                if len(out) >= limit:
                    return {"strings": out, "truncated": True, "dex_parsed": parsed}
    return {"strings": out, "truncated": False, "dex_parsed": parsed}


def dex_classes(path: str, limit: int = 500) -> dict:
    classes = set()
    for name, data in _read_members(path).items():
        if not name.endswith(".dex"):
            continue
        strings = _dex_strings(data) or [s for _, s in _strings(data)]
        for s in strings:
            if re.fullmatch(r"L[\w/$]+;", s):
                classes.add(s)
            for m in re.finditer(r"L[\w/$]+;", s):
                classes.add(m.group())
    ordered = sorted(classes)
    return {"classes": ordered[:limit], "count": len(ordered),
            "truncated": len(ordered) > limit}


def member_list(path: str) -> dict:
    members = _read_members(path)
    items = [{"name": n, "size": len(d),
              "kind": next((k for magic, k in MAGICS if d.startswith(magic)), "?")}
             for n, d in sorted(members.items())]
    return {"members": items, "count": len(items),
            "total_size": sum(i["size"] for i in items)}


def member_hashes(path: str) -> dict:
    return {"hashes": {n: hashlib.sha256(d).hexdigest()
                       for n, d in sorted(_read_members(path).items())}}


def native_inventory(path: str) -> dict:
    libs = []
    for name, data in _read_members(path).items():
        if name.endswith(".so"):
            parts = name.split("/")
            libs.append({"name": name, "size": len(data),
                         "abi": parts[1] if len(parts) > 2 and parts[0] == "lib" else "?",
                         "sha256": hashlib.sha256(data).hexdigest()})
    return {"native_libs": libs, "count": len(libs),
            "abis": sorted({lib["abi"] for lib in libs})}


def cert_inventory(path: str) -> dict:
    certs = []
    for name, data in _read_members(path).items():
        if name.startswith("META-INF/") and name.rsplit(".", 1)[-1] in ("RSA", "DSA", "EC", "SF", "MF"):
            certs.append({"name": name, "size": len(data),
                          "sha256": hashlib.sha256(data).hexdigest()})
    return {"cert_files": certs, "count": len(certs),
            "note": "hash do arquivo de assinatura; identidade do assinante exige apksigner/apkanalyzer"}


def sdk_detect(path: str) -> dict:
    found = {}
    members = _read_members(path)
    for sdk, markers in SDK_MARKERS.items():
        hits = [name for name, data in members.items()
                if any(mk.lower() in data.lower() or mk.lower() in name.lower().encode()
                       for mk in markers)]
        if hits:
            found[sdk] = sorted(set(hits))[:5]
    return {"sdks": found, "count": len(found)}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def entropy_scan(path: str) -> dict:
    rows = []
    for name, data in _read_members(path).items():
        if len(data) < 256:
            continue
        e = round(_entropy(data), 3)
        rows.append({"member": name, "size": len(data), "entropy": e,
                     "hint": "alta: possível pack/criptografia" if e > 7.5 else ""})
    rows.sort(key=lambda r: -r["entropy"])
    return {"members": rows[:50]}


def obfuscation_hint(path: str) -> dict:
    classes = dex_classes(path, limit=100000)["classes"]
    if not classes:
        return {"classes": 0, "verdict": "sem classes legíveis"}
    short = [c for c in classes
             if len(c.rsplit("/", 1)[-1].strip(";")) <= 2]
    ratio = round(len(short) / len(classes), 3)
    return {"classes": len(classes), "short_names": len(short), "ratio": ratio,
            "verdict": ("provável ofuscação (R8/ProGuard)" if ratio > 0.3
                        else "nomes majoritariamente legíveis")}


def components_hint(path: str) -> dict:
    raw = _read_members(path).get("AndroidManifest.xml", b"")
    found = [s for _, s in _strings(raw)]
    found += [m.group().decode("utf-16-le", "replace")
              for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", raw)]
    actions = sorted({s for s in found if s.startswith("android.intent.action.")})
    classes = sorted({s for s in found
                      if re.fullmatch(r"[a-z][\w]*(\.[A-Za-z][\w]*)+", s)})
    return {"intent_actions": actions, "component_class_hints": classes[:100],
            "note": "dicas da string pool; componentes exatos exigem apktool/aapt"}


def apk_diff(path_a: str, path_b: str) -> dict:
    a, b = _read_members(path_a), _read_members(path_b)
    ha = {n: hashlib.sha256(d).hexdigest() for n, d in a.items()}
    hb = {n: hashlib.sha256(d).hexdigest() for n, d in b.items()}
    return {"added": sorted(set(hb) - set(ha)),
            "removed": sorted(set(ha) - set(hb)),
            "changed": sorted(n for n in set(ha) & set(hb) if ha[n] != hb[n]),
            "unchanged": sum(1 for n in set(ha) & set(hb) if ha[n] == hb[n])}


def mitm_parse_jsonl(path: str, limit: int = 200) -> dict:
    """Lê fluxos exportados em JSONL (mitmdump --set flow_detail / script)."""
    flows, hosts = [], Counter()
    for line in Path(path).read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        req = item.get("request", item)
        host = req.get("host") or req.get("pretty_host") or "?"
        hosts[host] += 1
        if len(flows) < limit:
            flows.append({"method": req.get("method", "?"), "host": host,
                          "path": str(req.get("path", ""))[:200],
                          "status": (item.get("response") or {}).get("status_code")})
    return {"flows": flows, "hosts": dict(hosts.most_common(50)),
            "total": sum(hosts.values())}
