"""Núcleo somente-leitura de análise estática de APK/ELF.

Zero dependências, zero rede, zero escrita: toda ferramenta lê bytes e
devolve evidência. Operações de escrita não existem neste núcleo; o
servidor MCP recusa qualquer ferramenta fora da lista somente-leitura.
"""
from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from pathlib import Path

MAX_MEMBER = 64 * 1024 * 1024  # teto por membro do APK (anti zip-bomb)

# Constantes públicas clássicas (FIPS 180 / FIPS 197), início das tabelas.
CRYPTO_TABLES = {
    "md5_iv": bytes.fromhex("0123456789abcdeffedcba9876543210"),
    "sha1_iv": bytes.fromhex("67452301efcdab8998badcfe10325476c3d2e1f0"),
    "sha256_iv": bytes.fromhex("6a09e667bb67ae853c6ef372a54ff53a"),
    "aes_sbox": bytes.fromhex(
        "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    ),
    "aes_inv_sbox": bytes.fromhex(
        "52096ad53036a538bf40a39e81f3d7fb7ceeffa2478dc39e2fb2b5d3cd2ee0e1"
    ),
}

DETECT_PATTERNS = {
    "debugger": [b"isDebuggerConnected", b"TracerPid", b"ptrace", b"JDWP"],
    "root": [b"/system/bin/su", b"Superuser.apk", b"test-keys", b"magisk", b"RootBeer"],
    "signature": [b"GET_SIGNATURES", b"signingInfo", b"getPackageInfo"],
    "frida": [b"frida", b"gum-js-loop", b"linjector"],
    "emulator": [b"goldfish", b"ranchu", b"Genymotion", b"sdk_gphone"],
}

SECRET_PATTERNS = {
    "aws_access_key": re.compile(rb"AKIA[0-9A-Z]{16}"),
    "google_api_key": re.compile(rb"AIza[0-9A-Za-z_\-]{35}"),
    "private_key_block": re.compile(rb"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    "jwt": re.compile(rb"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    "generic_assignment": re.compile(
        rb"(?i)(?:api[_-]?key|secret|password|token)\s*[:=]\s*[\"'][^\"']{8,}[\"']"
    ),
}

PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")


def _read_members(path: str) -> dict[str, bytes]:
    """Lê membros de um APK (zip) com teto de tamanho; ou o arquivo cru."""
    p = Path(path)
    data = p.read_bytes()
    if zipfile.is_zipfile(p):
        out: dict[str, bytes] = {}
        with zipfile.ZipFile(p) as z:
            for info in z.infolist():
                if info.is_dir() or info.file_size > MAX_MEMBER:
                    continue
                out[info.filename] = z.read(info.filename)
        return out
    return {p.name: data}


def apk_overview(path: str) -> dict:
    p = Path(path)
    data = p.read_bytes()
    members = _read_members(path)
    kinds = {"dex": [], "native": [], "manifest": False, "certs": []}
    for name in members:
        if name.endswith(".dex"):
            kinds["dex"].append(name)
        elif name.endswith(".so"):
            kinds["native"].append(name)
        elif name == "AndroidManifest.xml":
            kinds["manifest"] = True
        elif name.startswith("META-INF/") and name.rsplit(".", 1)[-1] in ("RSA", "DSA", "EC", "SF"):
            kinds["certs"].append(name)
    return {
        "file": p.name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "members": len(members),
        **kinds,
    }


def _strings(data: bytes, min_len: int = 4) -> list[tuple[int, str]]:
    return [(m.start(), m.group().decode("ascii", "replace"))
            for m in PRINTABLE.finditer(data) if len(m.group()) >= min_len]


def manifest_scan(path: str) -> dict:
    """Extrai strings do AndroidManifest (binário ou texto) e permissões."""
    members = _read_members(path)
    raw = members.get("AndroidManifest.xml", b"")
    found = [s for _, s in _strings(raw)]
    # string pool binário também guarda UTF-16LE
    found += [m.group().decode("utf-16-le", "replace")
              for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", raw)]
    perms = sorted({s for s in found if s.startswith("android.permission.")})
    package = next((s for s in found if re.fullmatch(r"[a-z][\w]*(\.[a-z][\w]*)+", s)), None)
    return {"package_hint": package, "permissions": perms, "strings": len(found)}


def strings_scan(path: str, query: str, limit: int = 50) -> dict:
    hits = []
    for name, data in _read_members(path).items():
        for off, s in _strings(data):
            if query.lower() in s.lower():
                hits.append({"member": name, "offset": off, "string": s[:200]})
                if len(hits) >= limit:
                    return {"query": query, "hits": hits, "truncated": True}
    return {"query": query, "hits": hits, "truncated": False}


def secrets_scan(path: str) -> dict:
    """Acha padrões de segredo e devolve REDIGIDO (nunca o valor)."""
    findings = []
    for name, data in _read_members(path).items():
        for kind, rx in SECRET_PATTERNS.items():
            for m in rx.finditer(data):
                findings.append({
                    "member": name, "offset": m.start(), "kind": kind,
                    "preview": m.group()[:4].decode("ascii", "replace") + "…[redigido]",
                })
    return {"findings": findings, "count": len(findings)}


def crypto_constants(path: str, variants: bool = True) -> dict:
    """Localiza tabelas de constantes e detecta variante mexida.

    Variante = janela do mesmo tamanho com >=75% dos bytes iguais à tabela
    conhecida mas não idêntica: sinal de constante alterada de propósito.
    """
    results = []
    for name, data in _read_members(path).items():
        for table, needle in CRYPTO_TABLES.items():
            start = 0
            exact = []
            while (i := data.find(needle, start)) >= 0:
                exact.append(i)
                start = i + 1
            entry = {"member": name, "table": table, "exact_offsets": exact, "variants": []}
            if variants and not exact and len(data) >= len(needle):
                need = int(len(needle) * 0.75)
                # ancora nos 4 primeiros bytes pra não varrer tudo
                anchor = needle[:4]
                pos = 0
                while (i := data.find(anchor, pos)) >= 0 and i + len(needle) <= len(data):
                    window = data[i:i + len(needle)]
                    same = sum(a == b for a, b in zip(window, needle))
                    if need <= same < len(needle):
                        entry["variants"].append({"offset": i, "matching_bytes": same,
                                                   "of": len(needle)})
                    pos = i + 1
            if exact or entry["variants"]:
                results.append(entry)
    return {"tables": results}


def detect_probe(path: str) -> dict:
    """Observação estática: onde o app checa debugger/root/assinatura/etc.

    Não altera nada, não faz bypass: só mapeia a evidência.
    """
    report: dict[str, list] = {k: [] for k in DETECT_PATTERNS}
    for name, data in _read_members(path).items():
        for kind, needles in DETECT_PATTERNS.items():
            for needle in needles:
                start = 0
                while (i := data.find(needle, start)) >= 0:
                    report[kind].append({"member": name, "offset": i,
                                          "marker": needle.decode()})
                    start = i + 1
    return {k: v for k, v in report.items() if v}


def dex_xrefs(path: str, symbol: str, limit: int = 50) -> dict:
    """Referências textuais a um símbolo dentro dos .dex (offset exato)."""
    hits = []
    needle = symbol.encode()
    for name, data in _read_members(path).items():
        if not name.endswith(".dex"):
            continue
        start = 0
        while (i := data.find(needle, start)) >= 0 and len(hits) < limit:
            hits.append({"member": name, "offset": i})
            start = i + 1
    return {"symbol": symbol, "refs": hits, "count": len(hits)}


def elf_checksec(path: str) -> dict:
    """Cabeçalho ELF + sinais de hardening de cada .so (ou do arquivo)."""
    out = []
    for name, data in _read_members(path).items():
        if data[:4] != b"\x7fELF":
            continue
        ei_class, ei_data = data[4], data[5]
        endian = "<" if ei_data == 1 else ">"
        e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
        out.append({
            "member": name,
            "bits": 64 if ei_class == 2 else 32,
            "type": {2: "EXEC", 3: "DYN/PIE"}.get(e_type, e_type),
            "machine": e_machine,
            "stack_canary": b"__stack_chk_fail" in data,
            "fortify": b"_chk" in data,
            "relro_hint": b"GNU_RELRO" in data,
        })
    return {"elf_files": out}
