"""Testes com APK sintético de laboratório (nenhum app real)."""
import io
import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from kovantu_android_re import core, server  # noqa: E402


def make_apk(tmp_path):
    aes = bytearray(core.CRYPTO_TABLES["aes_sbox"])
    variant = bytearray(core.CRYPTO_TABLES["sha256_iv"])
    variant[10] ^= 0xFF  # constante mexida de propósito
    elf = bytearray(64)
    elf[:4] = b"\x7fELF"; elf[4] = 2; elf[5] = 1
    elf[16:18] = (3).to_bytes(2, "little")   # DYN/PIE
    elf[18:20] = (183).to_bytes(2, "little")  # AArch64
    so = bytes(elf) + bytes(aes) + bytes(variant) + b"__stack_chk_fail\x00TracerPid\x00"
    dex = (b"dex\n035\x00Lcom/lab/Main; isDebuggerConnected /system/bin/su "
           b"AKIAIOSFODNN7EXAMPLE api_key = 'segredo-de-laboratorio' frida")
    manifest = ("com.lab.teste\x00android.permission.INTERNET\x00"
                "android.permission.CAMERA\x00").encode()
    apk = tmp_path / "lab.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", manifest)
        z.writestr("classes.dex", dex)
        z.writestr("lib/arm64-v8a/liblab.so", so)
        z.writestr("META-INF/CERT.RSA", b"cert")
    return str(apk)


def test_overview(tmp_path):
    r = core.apk_overview(make_apk(tmp_path))
    assert r["dex"] == ["classes.dex"] and r["manifest"] and r["certs"]
    assert len(r["sha256"]) == 64


def test_manifest(tmp_path):
    r = core.manifest_scan(make_apk(tmp_path))
    assert r["permissions"] == ["android.permission.CAMERA", "android.permission.INTERNET"]


def test_strings_and_xrefs(tmp_path):
    apk = make_apk(tmp_path)
    assert core.strings_scan(apk, "debugger")["hits"]
    assert core.dex_xrefs(apk, "Lcom/lab/Main;")["count"] == 1


def test_secrets_redacted(tmp_path):
    r = core.secrets_scan(make_apk(tmp_path))
    kinds = {f["kind"] for f in r["findings"]}
    assert "aws_access_key" in kinds and "generic_assignment" in kinds
    assert "segredo-de-laboratorio" not in json.dumps(r)


def test_crypto_exact_and_variant(tmp_path):
    r = core.crypto_constants(make_apk(tmp_path))
    by = {t["table"]: t for t in r["tables"]}
    assert by["aes_sbox"]["exact_offsets"]
    assert by["sha256_iv"]["variants"][0]["matching_bytes"] == 15


def test_detect_probe(tmp_path):
    r = core.detect_probe(make_apk(tmp_path))
    assert {"debugger", "root", "frida"} <= set(r)


def test_elf_checksec(tmp_path):
    r = core.elf_checksec(make_apk(tmp_path))["elf_files"][0]
    assert r["bits"] == 64 and r["type"] == "DYN/PIE" and r["stack_canary"]


def test_mcp_list_call_and_refusal(tmp_path):
    apk = make_apk(tmp_path)
    tools = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert len(tools["result"]["tools"]) >= 60
    ok = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                        "params": {"name": "apk_overview", "arguments": {"path": apk}}})
    assert "sha256" in ok["result"]["content"][0]["text"]
    bad = server.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                         "params": {"name": "patch_and_reinstall", "arguments": {}}})
    assert bad["error"]["code"] == -32602
