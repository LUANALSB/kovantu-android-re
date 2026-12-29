"""Grupos externos: descompilar, patch/build/assinatura, Frida, mitm, adb.

Regra da casa, sem exceção: ferramenta destrutiva ou externa NÃO executa
sem `confirm=true`. Sem confirmação, devolve a prévia exata do que
rodaria (`would_run`) e não toca em nada. Binário ausente degrada com
erro claro dizendo o que instalar — nada é baixado automaticamente.
Comando sempre em lista (sem shell), timeout sempre presente.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

BINARIES = ["jadx", "apktool", "baksmali", "aapt", "apkanalyzer", "adb",
            "frida", "frida-ps", "mitmdump", "apksigner", "zipalign", "keytool"]

INSTALL_HINTS = {
    "jadx": "github.com/skylot/jadx (release oficial) ou pacote da distro",
    "apktool": "apktool.org (jar + script) ou pacote da distro",
    "baksmali": "github.com/google/smali (releases)",
    "aapt": "Android SDK build-tools (sdkmanager)",
    "apkanalyzer": "Android SDK cmdline-tools (sdkmanager)",
    "adb": "Android SDK platform-tools (sdkmanager)",
    "frida": "pip install frida-tools (ambiente isolado)",
    "frida-ps": "pip install frida-tools (ambiente isolado)",
    "mitmdump": "pip install mitmproxy (ambiente isolado) ou mitmproxy.org",
    "apksigner": "Android SDK build-tools (sdkmanager)",
    "zipalign": "Android SDK build-tools (sdkmanager)",
    "keytool": "JDK (OpenJDK) da distro",
}

# Injetáveis para teste (mock): runner(cmd, timeout)->dict; which(nome)->path|None
RUNNER = None
WHICH = None


def _which(name: str) -> str | None:
    return (WHICH or shutil.which)(name)


def _run(cmd: list[str], timeout: int = 180) -> dict:
    if RUNNER is not None:
        return RUNNER(cmd, timeout)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, shell=False)
        return {"rc": proc.returncode, "stdout": proc.stdout[-20000:],
                "stderr": proc.stderr[-5000:]}
    except subprocess.TimeoutExpired as exc:
        return {"rc": None, "timeout": True,
                "stdout": (exc.stdout or b"").decode("utf-8", "replace")[-20000:]
                if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
                "stderr": "timeout: processo encerrado pelo teto de tempo"}


def _gate(tool: str, preview, confirm: bool) -> dict | None:
    """None = pode executar. Dict = bloqueado com prévia (nada executou)."""
    if confirm is True:
        return None
    return {"blocked": True, "tool": tool,
            "reason": "ferramenta externa/destrutiva exige confirm=true",
            "would_run": preview}


def _exec(tool: str, binary: str, cmd: list[str], confirm: bool,
          timeout: int = 180) -> dict:
    blocked = _gate(tool, cmd, confirm)
    if blocked:
        return blocked
    if _which(binary) is None:
        return {"error": f"binário ausente: {binary}",
                "install_hint": INSTALL_HINTS.get(binary, ""),
                "would_run": cmd}
    result = _run(cmd, timeout)
    result["cmd"] = cmd
    return result


def env_check() -> dict:
    """Quais binários externos existem nesta máquina (só detecção)."""
    return {"binaries": {b: {"present": _which(b) is not None,
                             "path": _which(b),
                             "install_hint": INSTALL_HINTS[b]}
                         for b in BINARIES}}


def setup_plan() -> dict:
    """Plano de instalação manual — esta ferramenta não baixa nada."""
    missing = [b for b in BINARIES if _which(b) is None]
    return {"missing": missing,
            "plan": {b: INSTALL_HINTS[b] for b in missing},
            "rule": "instale da fonte oficial, confira o hash publicado "
                    "pelo projeto e só então use; nenhum download automático"}


# ---------------------------------------------------------------- descompilar
def jadx_decompile(path: str, out_dir: str, confirm: bool = False) -> dict:
    return _exec("jadx_decompile", "jadx",
                 ["jadx", "-d", out_dir, "--show-bad-code", path], confirm, 600)


def jadx_single_class(path: str, class_name: str, confirm: bool = False) -> dict:
    return _exec("jadx_single_class", "jadx",
                 ["jadx", "--single-class", class_name, path], confirm, 300)


def apktool_decode(path: str, out_dir: str, confirm: bool = False) -> dict:
    return _exec("apktool_decode", "apktool",
                 ["apktool", "d", "-f", "-o", out_dir, path], confirm, 600)


def baksmali_disassemble(path: str, out_dir: str, confirm: bool = False) -> dict:
    return _exec("baksmali_disassemble", "baksmali",
                 ["baksmali", "d", "-o", out_dir, path], confirm, 300)


def aapt_badging(path: str, confirm: bool = False) -> dict:
    return _exec("aapt_badging", "aapt", ["aapt", "dump", "badging", path], confirm)


def aapt_permissions(path: str, confirm: bool = False) -> dict:
    return _exec("aapt_permissions", "aapt",
                 ["aapt", "dump", "permissions", path], confirm)


def apkanalyzer_manifest(path: str, confirm: bool = False) -> dict:
    return _exec("apkanalyzer_manifest", "apkanalyzer",
                 ["apkanalyzer", "manifest", "print", path], confirm)


# ------------------------------------------------------- patch / build / sign
def apktool_build(project_dir: str, out_apk: str, confirm: bool = False) -> dict:
    return _exec("apktool_build", "apktool",
                 ["apktool", "b", "-o", out_apk, project_dir], confirm, 600)


def zipalign_apk(in_apk: str, out_apk: str, confirm: bool = False) -> dict:
    return _exec("zipalign_apk", "zipalign",
                 ["zipalign", "-f", "-p", "4", in_apk, out_apk], confirm)


def apksigner_verify(path: str, confirm: bool = False) -> dict:
    return _exec("apksigner_verify", "apksigner",
                 ["apksigner", "verify", "--print-certs", path], confirm)


def apksigner_sign(in_apk: str, out_apk: str, keystore: str, alias: str,
                   password_env: str = "KOVANTU_KEYSTORE_PASSWORD",
                   confirm: bool = False) -> dict:
    """Senha só via variável de ambiente nomeada — nunca em argumento/log."""
    cmd = ["apksigner", "sign", "--ks", keystore, "--ks-key-alias", alias,
           "--ks-pass", f"env:{password_env}", "--out", out_apk, in_apk]
    blocked = _gate("apksigner_sign", cmd, confirm)
    if blocked:
        return blocked
    if not os.environ.get(password_env):
        return {"error": f"variável {password_env} vazia: defina a senha nela "
                         "(nunca passe senha como argumento)", "would_run": cmd}
    return _exec("apksigner_sign", "apksigner", cmd, True)


def keystore_create(keystore: str, alias: str,
                    password_env: str = "KOVANTU_KEYSTORE_PASSWORD",
                    confirm: bool = False) -> dict:
    cmd = ["keytool", "-genkeypair", "-keystore", keystore, "-alias", alias,
           "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
           "-storepass:env", password_env, "-keypass:env", password_env,
           "-dname", "CN=Laboratorio, O=Lab, C=BR"]
    blocked = _gate("keystore_create", cmd, confirm)
    if blocked:
        return blocked
    if not os.environ.get(password_env):
        return {"error": f"variável {password_env} vazia", "would_run": cmd}
    return _exec("keystore_create", "keytool", cmd, True)


def extract_member(path: str, member: str, out_file: str,
                   confirm: bool = False) -> dict:
    blocked = _gate("extract_member", f"extrair {member} -> {out_file}", confirm)
    if blocked:
        return blocked
    with zipfile.ZipFile(path) as z:
        data = z.read(member)
    Path(out_file).parent.mkdir(parents=True, exist_ok=True)
    Path(out_file).write_bytes(data)
    return {"extracted": member, "out_file": out_file, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def repack_zip(path: str, out_apk: str, drop_signatures: bool = True,
               confirm: bool = False) -> dict:
    """Recopia o APK (zip) sem as assinaturas antigas, pronto pra reassinar."""
    blocked = _gate("repack_zip", f"reempacotar {path} -> {out_apk}", confirm)
    if blocked:
        return blocked
    kept, dropped = 0, []
    with zipfile.ZipFile(path) as zin, \
            zipfile.ZipFile(out_apk, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            if drop_signatures and info.filename.startswith("META-INF/") and \
                    info.filename.rsplit(".", 1)[-1] in ("RSA", "DSA", "EC", "SF", "MF"):
                dropped.append(info.filename)
                continue
            zout.writestr(info.filename, zin.read(info.filename))
            kept += 1
    return {"out_apk": out_apk, "kept": kept, "dropped": dropped,
            "note": "assinatura removida: reassine com apksigner_sign antes de instalar"}


def smali_patch(file_path: str, find: str, replace: str,
                confirm: bool = False) -> dict:
    """Troca texto num .smali/manifest de texto, com backup .orig ao lado."""
    p = Path(file_path)
    text = p.read_text(errors="replace")
    count = text.count(find)
    preview = {"file": file_path, "occurrences": count,
               "find": find[:120], "replace": replace[:120]}
    blocked = _gate("smali_patch", preview, confirm)
    if blocked:
        return blocked
    if count == 0:
        return {"error": "texto não encontrado, nada alterado", **preview}
    backup = p.with_suffix(p.suffix + ".orig")
    if not backup.exists():
        backup.write_text(text)
    p.write_text(text.replace(find, replace))
    return {"patched": file_path, "occurrences": count, "backup": str(backup)}


def byte_patch(in_file: str, out_file: str, offset: int, hex_bytes: str,
               confirm: bool = False) -> dict:
    """Patch de bytes numa CÓPIA (original intocado), com hash antes/depois."""
    data = bytearray(Path(in_file).read_bytes())
    patch = bytes.fromhex(hex_bytes.replace(" ", ""))
    preview = {"in_file": in_file, "out_file": out_file, "offset": offset,
               "old_bytes": data[offset:offset + len(patch)].hex(),
               "new_bytes": patch.hex()}
    blocked = _gate("byte_patch", preview, confirm)
    if blocked:
        return blocked
    if offset < 0 or offset + len(patch) > len(data):
        return {"error": "offset fora do arquivo, nada alterado", **preview}
    before = hashlib.sha256(bytes(data)).hexdigest()
    data[offset:offset + len(patch)] = patch
    Path(out_file).write_bytes(bytes(data))
    return {**preview, "sha256_before": before,
            "sha256_after": hashlib.sha256(bytes(data)).hexdigest()}


# --------------------------------------------------------------------- Frida
FRIDA_TEMPLATES = {
    "trace_method": """// Observação: registra chamadas de um método (app próprio/lab).
Java.perform(function () {
  var Cls = Java.use('CLASSE_AQUI');
  Cls.METODO_AQUI.implementation = function () {
    console.log('[trace] METODO_AQUI args=' + JSON.stringify(arguments));
    var ret = this.METODO_AQUI.apply(this, arguments);
    console.log('[trace] retorno=' + ret);
    return ret;
  };
});
""",
    "list_classes": """// Observação: lista classes carregadas que casam com o filtro.
Java.perform(function () {
  Java.enumerateLoadedClasses({
    onMatch: function (name) {
      if (name.toLowerCase().indexOf('FILTRO_AQUI') >= 0) console.log(name);
    },
    onComplete: function () { console.log('[fim]'); }
  });
});
""",
    "log_strings": """// Observação: registra strings criadas a partir de bytes (amostra).
Java.perform(function () {
  var Str = Java.use('java.lang.String');
  Str.$init.overload('[B').implementation = function (bytes) {
    var ret = this.$init(bytes);
    try { console.log('[string] ' + ret.toString().substring(0, 200)); } catch (e) {}
    return ret;
  };
});
""",
    "native_hook": """// Observação: registra chamadas a uma função nativa exportada.
var addr = Module.findExportByName('LIB_AQUI.so', 'FUNCAO_AQUI');
if (addr) {
  Interceptor.attach(addr, {
    onEnter: function (args) { console.log('[native] FUNCAO_AQUI'); }
  });
} else { console.log('[native] export não encontrado'); }
""",
}


def frida_templates() -> dict:
    return {"templates": sorted(FRIDA_TEMPLATES),
            "note": "templates de observação para app próprio/lab; "
                    "bypass pronto de proteção de terceiro fica de fora, de propósito"}


def frida_template(name: str) -> dict:
    if name not in FRIDA_TEMPLATES:
        return {"error": f"template desconhecido: {name}",
                "available": sorted(FRIDA_TEMPLATES)}
    return {"name": name, "script": FRIDA_TEMPLATES[name]}


def frida_write_template(name: str, out_file: str, confirm: bool = False) -> dict:
    blocked = _gate("frida_write_template", f"escrever template {name} -> {out_file}",
                    confirm)
    if blocked:
        return blocked
    if name not in FRIDA_TEMPLATES:
        return {"error": f"template desconhecido: {name}"}
    Path(out_file).write_text(FRIDA_TEMPLATES[name])
    return {"written": out_file, "template": name}


def frida_ps(confirm: bool = False) -> dict:
    return _exec("frida_ps", "frida-ps", ["frida-ps", "-Uai"], confirm, 60)


def frida_spawn(package: str, script: str, seconds: int = 20,
                confirm: bool = False) -> dict:
    return _exec("frida_spawn", "frida",
                 ["frida", "-U", "-f", package, "-l", script, "-q"],
                 confirm, max(5, min(int(seconds), 300)))


def frida_attach(process: str, script: str, seconds: int = 20,
                 confirm: bool = False) -> dict:
    return _exec("frida_attach", "frida",
                 ["frida", "-U", "-n", process, "-l", script, "-q"],
                 confirm, max(5, min(int(seconds), 300)))


# ---------------------------------------------------------------------- mitm
def mitm_capture(out_file: str, port: int = 8080, seconds: int = 60,
                 confirm: bool = False) -> dict:
    return _exec("mitm_capture", "mitmdump",
                 ["mitmdump", "-p", str(int(port)), "-w", out_file],
                 confirm, max(5, min(int(seconds), 600)))


def device_proxy_set(host: str, port: int = 8080, serial: str = "",
                     confirm: bool = False) -> dict:
    cmd = _adb(serial) + ["shell", "settings", "put", "global",
                          "http_proxy", f"{host}:{int(port)}"]
    return _exec("device_proxy_set", "adb", cmd, confirm, 60)


def device_proxy_clear(serial: str = "", confirm: bool = False) -> dict:
    cmd = _adb(serial) + ["shell", "settings", "put", "global", "http_proxy", ":0"]
    return _exec("device_proxy_clear", "adb", cmd, confirm, 60)


def mitm_cert_push(cert_file: str, serial: str = "",
                   confirm: bool = False) -> dict:
    cmd = _adb(serial) + ["push", cert_file, "/sdcard/Download/mitm-ca.pem"]
    result = _exec("mitm_cert_push", "adb", cmd, confirm, 120)
    if "blocked" not in result and "error" not in result:
        result["next_step"] = ("instale o certificado em Configurações > "
                               "Segurança > Instalar certificado (toque manual)")
    return result


# ----------------------------------------------------------------------- adb
def _adb(serial: str = "") -> list[str]:
    return ["adb"] + (["-s", serial] if serial else [])


def adb_devices(confirm: bool = False) -> dict:
    return _exec("adb_devices", "adb", ["adb", "devices", "-l"], confirm, 60)


def adb_shell(command: str, serial: str = "", confirm: bool = False) -> dict:
    return _exec("adb_shell", "adb", _adb(serial) + ["shell", command],
                 confirm, 120)


def adb_install(path: str, serial: str = "", confirm: bool = False) -> dict:
    return _exec("adb_install", "adb", _adb(serial) + ["install", "-r", path],
                 confirm, 300)


def adb_uninstall(package: str, serial: str = "", confirm: bool = False) -> dict:
    return _exec("adb_uninstall", "adb", _adb(serial) + ["uninstall", package],
                 confirm, 120)


def adb_pull(remote: str, local: str, serial: str = "",
             confirm: bool = False) -> dict:
    return _exec("adb_pull", "adb", _adb(serial) + ["pull", remote, local],
                 confirm, 300)


def adb_push(local: str, remote: str, serial: str = "",
             confirm: bool = False) -> dict:
    return _exec("adb_push", "adb", _adb(serial) + ["push", local, remote],
                 confirm, 300)


def adb_logcat(lines: int = 200, serial: str = "", confirm: bool = False) -> dict:
    return _exec("adb_logcat", "adb",
                 _adb(serial) + ["logcat", "-d", "-t", str(max(1, min(int(lines), 5000)))],
                 confirm, 120)


def adb_screencap(out_file: str, serial: str = "", confirm: bool = False) -> dict:
    blocked = _gate("adb_screencap", f"capturar tela -> {out_file}", confirm)
    if blocked:
        return blocked
    if _which("adb") is None:
        return {"error": "binário ausente: adb", "install_hint": INSTALL_HINTS["adb"]}
    result = _run(_adb(serial) + ["exec-out", "screencap", "-p"], 60)
    return {"note": "saída binária não embutida na resposta; use adb_pull "
                    "de /sdcard/captura.png para arquivo", "rc": result.get("rc")}


def adb_pm_list(serial: str = "", confirm: bool = False) -> dict:
    return _exec("adb_pm_list", "adb",
                 _adb(serial) + ["shell", "pm", "list", "packages"], confirm, 120)


def adb_dumpsys_package(package: str, serial: str = "",
                        confirm: bool = False) -> dict:
    return _exec("adb_dumpsys_package", "adb",
                 _adb(serial) + ["shell", "dumpsys", "package", package],
                 confirm, 120)


def adb_forward(local_port: int, remote_port: int, serial: str = "",
                confirm: bool = False) -> dict:
    return _exec("adb_forward", "adb",
                 _adb(serial) + ["forward", f"tcp:{int(local_port)}",
                                 f"tcp:{int(remote_port)}"], confirm, 60)


def adb_start_app(package: str, serial: str = "", confirm: bool = False) -> dict:
    return _exec("adb_start_app", "adb",
                 _adb(serial) + ["shell", "monkey", "-p", package,
                                 "-c", "android.intent.category.LAUNCHER", "1"],
                 confirm, 60)


def adb_stop_app(package: str, serial: str = "", confirm: bool = False) -> dict:
    return _exec("adb_stop_app", "adb",
                 _adb(serial) + ["shell", "am", "force-stop", package],
                 confirm, 60)


def adb_clear_data(package: str, serial: str = "", confirm: bool = False) -> dict:
    return _exec("adb_clear_data", "adb",
                 _adb(serial) + ["shell", "pm", "clear", package], confirm, 60)


def adb_reboot(serial: str = "", confirm: bool = False) -> dict:
    return _exec("adb_reboot", "adb", _adb(serial) + ["reboot"], confirm, 60)
