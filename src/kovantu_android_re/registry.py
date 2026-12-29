"""Registro único de ferramentas: nome -> (função, grupo, args, gated, descrição).

args: dict nome->tipo JSON ("string"|"boolean"|"integer"); o prefixo "?"
marca opcional. gated=True = externa/destrutiva: exige confirm=true.
"""
from __future__ import annotations

from . import analysis, core, external

S, B, I = "string", "boolean", "integer"

# nome: (função, grupo, {arg: tipo}, gated, descrição)
TOOLS = {
    # --- estática (somente leitura, Python puro) ---
    "apk_overview": (core.apk_overview, "estatica", {"path": S}, False, "Resumo do APK: hash, membros, dex, nativos, certificados."),
    "manifest_scan": (core.manifest_scan, "estatica", {"path": S}, False, "Pacote (dica) e permissões do AndroidManifest."),
    "strings_scan": (core.strings_scan, "estatica", {"path": S, "query": S}, False, "Busca texto nas strings do APK com offset."),
    "secrets_scan": (core.secrets_scan, "estatica", {"path": S}, False, "Padrões de segredo, sempre redigidos."),
    "crypto_constants": (core.crypto_constants, "estatica", {"path": S}, False, "Tabelas MD5/SHA/AES e variantes mexidas."),
    "detect_probe": (core.detect_probe, "estatica", {"path": S}, False, "Onde o app checa debugger/root/assinatura (observação)."),
    "dex_xrefs": (core.dex_xrefs, "estatica", {"path": S, "symbol": S}, False, "Referências a um símbolo nos .dex."),
    "elf_checksec": (core.elf_checksec, "estatica", {"path": S}, False, "Hardening dos .so: PIE, canary, fortify, RELRO."),
    "urls_scan": (analysis.urls_scan, "estatica", {"path": S}, False, "URLs e IPs embutidos no APK."),
    "permissions_risk": (analysis.permissions_risk, "estatica", {"path": S}, False, "Permissões perigosas e por que importam."),
    "dex_strings": (analysis.dex_strings, "estatica", {"path": S, "?query": S}, False, "Strings do DEX com parse real da tabela."),
    "dex_classes": (analysis.dex_classes, "estatica", {"path": S}, False, "Classes declaradas/referenciadas nos .dex."),
    "member_list": (analysis.member_list, "estatica", {"path": S}, False, "Membros do APK com tamanho e tipo (magic bytes)."),
    "member_hashes": (analysis.member_hashes, "estatica", {"path": S}, False, "SHA-256 de cada membro."),
    "native_inventory": (analysis.native_inventory, "estatica", {"path": S}, False, "Bibliotecas nativas por ABI, com hash."),
    "cert_inventory": (analysis.cert_inventory, "estatica", {"path": S}, False, "Arquivos de assinatura e hashes."),
    "sdk_detect": (analysis.sdk_detect, "estatica", {"path": S}, False, "SDKs/frameworks conhecidos embutidos."),
    "entropy_scan": (analysis.entropy_scan, "estatica", {"path": S}, False, "Entropia por membro (sinal de pack/criptografia)."),
    "obfuscation_hint": (analysis.obfuscation_hint, "estatica", {"path": S}, False, "Sinal de ofuscação por nomes curtos de classe."),
    "components_hint": (analysis.components_hint, "estatica", {"path": S}, False, "Intent actions e classes de componente (dicas)."),
    "apk_diff": (analysis.apk_diff, "estatica", {"path_a": S, "path_b": S}, False, "Diff de membros entre dois APKs."),
    "mitm_parse_jsonl": (analysis.mitm_parse_jsonl, "mitm", {"path": S}, False, "Resume fluxos mitm exportados em JSONL."),
    "env_check": (external.env_check, "ambiente", {}, False, "Quais binários externos existem na máquina."),
    "setup_plan": (external.setup_plan, "ambiente", {}, False, "Como instalar os binários que faltam (nada é baixado)."),
    "frida_templates": (external.frida_templates, "frida", {}, False, "Lista templates Frida de observação."),
    "frida_template": (external.frida_template, "frida", {"name": S}, False, "Texto de um template Frida."),
    # --- descompilar (externo, gated) ---
    "jadx_decompile": (external.jadx_decompile, "descompilar", {"path": S, "out_dir": S}, True, "Descompila APK/DEX para Java com jadx."),
    "jadx_single_class": (external.jadx_single_class, "descompilar", {"path": S, "class_name": S}, True, "Descompila uma classe com jadx."),
    "apktool_decode": (external.apktool_decode, "descompilar", {"path": S, "out_dir": S}, True, "Decodifica APK (smali+recursos) com apktool."),
    "baksmali_disassemble": (external.baksmali_disassemble, "descompilar", {"path": S, "out_dir": S}, True, "Desmonta DEX para smali."),
    "aapt_badging": (external.aapt_badging, "descompilar", {"path": S}, True, "Metadados do APK via aapt."),
    "aapt_permissions": (external.aapt_permissions, "descompilar", {"path": S}, True, "Permissões declaradas via aapt."),
    "apkanalyzer_manifest": (external.apkanalyzer_manifest, "descompilar", {"path": S}, True, "AndroidManifest legível via apkanalyzer."),
    # --- patch / build / assinatura (gated) ---
    "apktool_build": (external.apktool_build, "patch", {"project_dir": S, "out_apk": S}, True, "Reconstrói APK de projeto apktool."),
    "zipalign_apk": (external.zipalign_apk, "patch", {"in_apk": S, "out_apk": S}, True, "Alinha APK com zipalign."),
    "apksigner_sign": (external.apksigner_sign, "patch", {"in_apk": S, "out_apk": S, "keystore": S, "alias": S, "?password_env": S}, True, "Assina APK (senha só via variável de ambiente)."),
    "apksigner_verify": (external.apksigner_verify, "patch", {"path": S}, True, "Verifica assinatura e mostra certificado."),
    "keystore_create": (external.keystore_create, "patch", {"keystore": S, "alias": S, "?password_env": S}, True, "Cria keystore de laboratório."),
    "extract_member": (external.extract_member, "patch", {"path": S, "member": S, "out_file": S}, True, "Extrai um membro do APK para arquivo."),
    "repack_zip": (external.repack_zip, "patch", {"path": S, "out_apk": S, "?drop_signatures": B}, True, "Reempacota APK removendo assinatura antiga."),
    "smali_patch": (external.smali_patch, "patch", {"file_path": S, "find": S, "replace": S}, True, "Troca texto em smali/manifest com backup."),
    "byte_patch": (external.byte_patch, "patch", {"in_file": S, "out_file": S, "offset": I, "hex_bytes": S}, True, "Patch de bytes numa cópia, hash antes/depois."),
    # --- Frida dinâmico (gated) ---
    "frida_ps": (external.frida_ps, "frida", {}, True, "Processos/apps no aparelho via Frida."),
    "frida_spawn": (external.frida_spawn, "frida", {"package": S, "script": S, "?seconds": I}, True, "Sobe app com script Frida por N segundos."),
    "frida_attach": (external.frida_attach, "frida", {"process": S, "script": S, "?seconds": I}, True, "Anexa script Frida a processo rodando."),
    "frida_write_template": (external.frida_write_template, "frida", {"name": S, "out_file": S}, True, "Escreve template Frida em arquivo."),
    # --- mitm (gated) ---
    "mitm_capture": (external.mitm_capture, "mitm", {"out_file": S, "?port": I, "?seconds": I}, True, "Captura tráfego com mitmdump por N segundos."),
    "device_proxy_set": (external.device_proxy_set, "mitm", {"host": S, "?port": I, "?serial": S}, True, "Aponta proxy HTTP do aparelho."),
    "device_proxy_clear": (external.device_proxy_clear, "mitm", {"?serial": S}, True, "Limpa proxy HTTP do aparelho."),
    "mitm_cert_push": (external.mitm_cert_push, "mitm", {"cert_file": S, "?serial": S}, True, "Envia CA do mitm pro aparelho (instalar é manual)."),
    # --- adb / aparelho (gated) ---
    "adb_devices": (external.adb_devices, "adb", {}, True, "Aparelhos conectados."),
    "adb_shell": (external.adb_shell, "adb", {"command": S, "?serial": S}, True, "Comando shell no aparelho."),
    "adb_install": (external.adb_install, "adb", {"path": S, "?serial": S}, True, "Instala/reinstala APK."),
    "adb_uninstall": (external.adb_uninstall, "adb", {"package": S, "?serial": S}, True, "Desinstala pacote."),
    "adb_pull": (external.adb_pull, "adb", {"remote": S, "local": S, "?serial": S}, True, "Baixa arquivo do aparelho."),
    "adb_push": (external.adb_push, "adb", {"local": S, "remote": S, "?serial": S}, True, "Envia arquivo pro aparelho."),
    "adb_logcat": (external.adb_logcat, "adb", {"?lines": I, "?serial": S}, True, "Últimas linhas do logcat."),
    "adb_screencap": (external.adb_screencap, "adb", {"out_file": S, "?serial": S}, True, "Captura de tela do aparelho."),
    "adb_pm_list": (external.adb_pm_list, "adb", {"?serial": S}, True, "Pacotes instalados."),
    "adb_dumpsys_package": (external.adb_dumpsys_package, "adb", {"package": S, "?serial": S}, True, "Detalhes de um pacote instalado."),
    "adb_forward": (external.adb_forward, "adb", {"local_port": I, "remote_port": I, "?serial": S}, True, "Redireciona porta local pro aparelho."),
    "adb_start_app": (external.adb_start_app, "adb", {"package": S, "?serial": S}, True, "Abre o app."),
    "adb_stop_app": (external.adb_stop_app, "adb", {"package": S, "?serial": S}, True, "Força parada do app."),
    "adb_clear_data": (external.adb_clear_data, "adb", {"package": S, "?serial": S}, True, "Limpa dados do app."),
    "adb_reboot": (external.adb_reboot, "adb", {"?serial": S}, True, "Reinicia o aparelho."),
}

GROUPS = sorted({spec[1] for spec in TOOLS.values()})


def schema(name: str) -> dict:
    _, _, args, gated, desc = TOOLS[name]
    props = {a.lstrip("?"): {"type": t} for a, t in args.items()}
    if gated:
        props["confirm"] = {"type": "boolean",
                            "description": "obrigatório true para executar; "
                                           "sem ele, só a prévia volta"}
    return {"name": name, "description": desc,
            "inputSchema": {"type": "object", "properties": props,
                            "required": [a for a in args if not a.startswith("?")]}}


def call(name: str, given: dict):
    fn, _, args, gated, _ = TOOLS[name]
    kwargs = {a.lstrip("?"): given[a.lstrip("?")]
              for a in args if a.lstrip("?") in given}
    if gated:
        kwargs["confirm"] = given.get("confirm") is True
    return fn(**kwargs)
