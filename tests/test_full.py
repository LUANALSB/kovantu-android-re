"""Testes dos grupos completos: análise expandida, portão, wrappers (mock).

Nenhum binário externo, aparelho ou rede: runner e which são falsos.
"""
import json
import struct
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from kovantu_android_re import analysis, external, registry, server  # noqa: E402


def make_dex(strings):
    """DEX mínimo válido só com tabela de strings."""
    header = bytearray(112)
    header[:8] = b"dex\n035\x00"
    ids_off = 112
    data_off = ids_off + 4 * len(strings)
    blob, offsets = bytearray(), []
    for s in strings:
        offsets.append(data_off + len(blob))
        raw = s.encode()
        blob.append(len(s))  # ULEB128 curto (strings de teste < 128)
        blob += raw + b"\x00"
    struct.pack_into("<II", header, 56, len(strings), ids_off)
    ids = b"".join(struct.pack("<I", o) for o in offsets)
    return bytes(header) + ids + bytes(blob)


def make_apk(tmp_path, name="lab.apk"):
    dex = make_dex(["Lcom/lab/Main;", "La/b;", "https://api.lab.example/v1",
                    "firebase", "android.permission.CAMERA"])
    manifest = ("com.lab.teste\x00android.permission.INTERNET\x00"
                "android.permission.CAMERA\x00"
                "android.intent.action.MAIN\x00").encode()
    apk = tmp_path / name
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", manifest)
        z.writestr("classes.dex", dex)
        z.writestr("lib/arm64-v8a/liblab.so", b"\x7fELF" + bytes(200))
        z.writestr("META-INF/CERT.RSA", b"cert")
        z.writestr("assets/dados.bin", bytes(range(256)) * 4)
    return str(apk)


class FakeEnv:
    """Runner/which falsos: registra comandos, finge binário presente."""

    def __init__(self, present=True):
        self.commands = []
        self.present = present

    def __enter__(self):
        external.RUNNER = self._run
        external.WHICH = lambda name: f"/fake/{name}" if self.present else None
        return self

    def __exit__(self, *exc):
        external.RUNNER = external.WHICH = None

    def _run(self, cmd, timeout):
        self.commands.append((cmd, timeout))
        return {"rc": 0, "stdout": "ok", "stderr": ""}


# ------------------------------------------------------------- análise nova
def test_urls_and_permissions_risk(tmp_path):
    apk = make_apk(tmp_path)
    assert "https://api.lab.example/v1" in analysis.urls_scan(apk)["urls"]
    risk = analysis.permissions_risk(apk)
    assert risk["dangerous_count"] == 1
    assert risk["dangerous"][0]["permission"].endswith("CAMERA")


def test_dex_parse_real(tmp_path):
    apk = make_apk(tmp_path)
    r = analysis.dex_strings(apk, "lab")
    assert r["dex_parsed"] and any("Main" in s["string"] for s in r["strings"])
    classes = analysis.dex_classes(apk)
    assert "Lcom/lab/Main;" in classes["classes"]


def test_inventories_sdk_entropy(tmp_path):
    apk = make_apk(tmp_path)
    assert analysis.native_inventory(apk)["abis"] == ["arm64-v8a"]
    assert analysis.cert_inventory(apk)["count"] == 1
    assert "firebase" in analysis.sdk_detect(apk)["sdks"]
    top = analysis.entropy_scan(apk)["members"][0]
    assert top["entropy"] > 7.5  # bytes 0..255 repetidos
    assert analysis.member_list(apk)["count"] == 5
    assert len(analysis.member_hashes(apk)["hashes"]) == 5


def test_components_obfuscation_diff(tmp_path):
    apk = make_apk(tmp_path)
    assert "android.intent.action.MAIN" in \
        analysis.components_hint(apk)["intent_actions"]
    assert analysis.obfuscation_hint(apk)["classes"] >= 2
    other = make_apk(tmp_path, "lab2.apk")
    diff = analysis.apk_diff(apk, other)
    assert diff["added"] == [] and diff["changed"] == []


def test_mitm_parse_jsonl(tmp_path):
    f = tmp_path / "flows.jsonl"
    f.write_text(json.dumps({"request": {"method": "GET", "host": "api.lab",
                                         "path": "/v1"},
                             "response": {"status_code": 200}}) + "\nlixo\n")
    r = analysis.mitm_parse_jsonl(str(f))
    assert r["total"] == 1 and r["flows"][0]["status"] == 200


# ------------------------------------------------------------------- portão
def test_gate_blocks_without_confirm(tmp_path):
    with FakeEnv() as env:
        r = external.adb_install("app.apk")  # sem confirm
        assert r["blocked"] and r["would_run"][0] == "adb"
        assert env.commands == []  # nada executou


def test_gate_executes_with_confirm(tmp_path):
    with FakeEnv() as env:
        r = external.adb_install("app.apk", confirm=True)
        assert r["rc"] == 0
        assert env.commands[0][0] == ["adb", "install", "-r", "app.apk"]


def test_missing_binary_clear_error(tmp_path):
    with FakeEnv(present=False):
        r = external.jadx_decompile("app.apk", "out", confirm=True)
        assert "binário ausente: jadx" in r["error"] and r["install_hint"]


def test_env_check_and_setup_plan(tmp_path):
    with FakeEnv(present=False):
        assert external.env_check()["binaries"]["adb"]["present"] is False
        assert "adb" in external.setup_plan()["missing"]


def test_wrappers_build_expected_commands(tmp_path):
    cases = [
        (lambda: external.apktool_decode("a.apk", "out", confirm=True),
         ["apktool", "d", "-f", "-o", "out", "a.apk"]),
        (lambda: external.frida_spawn("com.lab", "s.js", confirm=True),
         ["frida", "-U", "-f", "com.lab", "-l", "s.js", "-q"]),
        (lambda: external.mitm_capture("f.mitm", confirm=True),
         ["mitmdump", "-p", "8080", "-w", "f.mitm"]),
        (lambda: external.device_proxy_set("192.168.0.10", confirm=True),
         ["adb", "shell", "settings", "put", "global", "http_proxy",
          "192.168.0.10:8080"]),
        (lambda: external.adb_logcat(50, confirm=True),
         ["adb", "logcat", "-d", "-t", "50"]),
    ]
    with FakeEnv() as env:
        for call, expected in cases:
            call()
            assert env.commands[-1][0] == expected


def test_sign_password_only_via_env(tmp_path, monkeypatch=None):
    import os
    os.environ.pop("KOVANTU_KEYSTORE_PASSWORD", None)
    with FakeEnv() as env:
        r = external.apksigner_sign("a.apk", "b.apk", "ks", "lab", confirm=True)
        assert "variável" in r["error"] and env.commands == []
        os.environ["KOVANTU_KEYSTORE_PASSWORD"] = "segredo-de-teste"
        try:
            r = external.apksigner_sign("a.apk", "b.apk", "ks", "lab",
                                        confirm=True)
            assert r["rc"] == 0
            assert "segredo-de-teste" not in json.dumps(env.commands)
        finally:
            os.environ.pop("KOVANTU_KEYSTORE_PASSWORD", None)


# ------------------------------------------------------------ patch (puro)
def test_smali_patch_with_backup(tmp_path):
    f = tmp_path / "Main.smali"
    f.write_text("invoke-virtual {p0}, Lcom/lab/Main;->checa()Z\n")
    blocked = external.smali_patch(str(f), "checa", "ok")
    assert blocked["blocked"] and "checa" in f.read_text()
    r = external.smali_patch(str(f), "checa", "ok", confirm=True)
    assert r["occurrences"] == 1 and "->ok()Z" in f.read_text()
    assert Path(r["backup"]).exists()


def test_byte_patch_copy_only(tmp_path):
    src = tmp_path / "a.bin"; src.write_bytes(b"\x00\x01\x02\x03")
    out = tmp_path / "b.bin"
    r = external.byte_patch(str(src), str(out), 1, "fffe", confirm=True)
    assert out.read_bytes() == b"\x00\xff\xfe\x03"
    assert src.read_bytes() == b"\x00\x01\x02\x03"  # original intocado
    assert r["sha256_before"] != r["sha256_after"]


def test_extract_and_repack(tmp_path):
    apk = make_apk(tmp_path)
    out = tmp_path / "classes.dex"
    external.extract_member(apk, "classes.dex", str(out), confirm=True)
    assert out.read_bytes().startswith(b"dex\n")
    repacked = tmp_path / "sem-assinatura.apk"
    r = external.repack_zip(apk, str(repacked), confirm=True)
    assert r["dropped"] == ["META-INF/CERT.RSA"]


def test_frida_templates(tmp_path):
    assert "trace_method" in external.frida_templates()["templates"]
    assert "Java.perform" in external.frida_template("trace_method")["script"]
    assert "error" in external.frida_template("nao-existe")


# ------------------------------------------------------------------ registro
def test_registry_groups_and_gate_flags(tmp_path):
    assert len(registry.TOOLS) >= 60
    for group in ("estatica", "descompilar", "patch", "frida", "mitm", "adb"):
        assert group in registry.GROUPS
    for name, (_, _, _, gated, _) in registry.TOOLS.items():
        schema = registry.schema(name)
        if gated:
            assert "confirm" in schema["inputSchema"]["properties"], name


def test_mcp_gated_call_blocked_without_confirm(tmp_path):
    resp = server.handle({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                          "params": {"name": "adb_uninstall",
                                     "arguments": {"package": "com.lab"}}})
    assert '"blocked": true' in resp["result"]["content"][0]["text"]


def test_cli_parse_confirm_and_types(tmp_path):
    name, given = server._parse_cli(
        ["byte_patch", "in.bin", "out.bin", "offset=16", "hex_bytes=ff",
         "--confirm"])
    assert given == {"offset": 16, "hex_bytes": "ff", "confirm": True,
                     "in_file": "in.bin", "out_file": "out.bin"}
