![Kovantu Android RE](assets/capa.png)

# kovantu-android-re

Engenharia reversa de Android para agentes de IA (MCP + CLI): análise
estática, descompilação, patch/rebuild/assinatura, Frida, interceptação
mitm e operações de aparelho — **65 ferramentas**, zero dependências
Python.

> Use só em aplicativo próprio ou de laboratório autorizado.

## A diferença: portão de aprovação

Servidores de RE costumam expor 100+ ferramentas que executam direto:
patch, reinstalação e hook como função de prateleira, e um `--setup`
que baixa binário de terceiro no fluxo normal.

Aqui é o contrário:

- **Análise estática roda direto** (somente leitura, Python puro).
- **Toda ferramenta externa ou destrutiva exige `confirm=true`.** Sem
  confirmação ela não executa nada: devolve `blocked` com a prévia
  exata do comando que rodaria (`would_run`). Dá pra auditar antes.
- **Nada é baixado automaticamente.** Binário ausente = erro claro com
  a fonte oficial pra instalar (`env_check` / `setup_plan`).
- Comando sempre em lista, sem shell, com timeout. Senha de keystore
  só via variável de ambiente, nunca em argumento ou log.
- Patch de bytes trabalha numa cópia; patch de texto guarda backup.

## Ferramentas

### Análise estática (somente leitura, sem binário externo) (21)

| Ferramenta | Portão | O que faz |
|---|---|---|
| `apk_overview` | — | Resumo do APK: hash, membros, dex, nativos, certificados. |
| `manifest_scan` | — | Pacote (dica) e permissões do AndroidManifest. |
| `strings_scan` | — | Busca texto nas strings do APK com offset. |
| `secrets_scan` | — | Padrões de segredo, sempre redigidos. |
| `crypto_constants` | — | Tabelas MD5/SHA/AES e variantes mexidas. |
| `detect_probe` | — | Onde o app checa debugger/root/assinatura (observação). |
| `dex_xrefs` | — | Referências a um símbolo nos .dex. |
| `elf_checksec` | — | Hardening dos .so: PIE, canary, fortify, RELRO. |
| `urls_scan` | — | URLs e IPs embutidos no APK. |
| `permissions_risk` | — | Permissões perigosas e por que importam. |
| `dex_strings` | — | Strings do DEX com parse real da tabela. |
| `dex_classes` | — | Classes declaradas/referenciadas nos .dex. |
| `member_list` | — | Membros do APK com tamanho e tipo (magic bytes). |
| `member_hashes` | — | SHA-256 de cada membro. |
| `native_inventory` | — | Bibliotecas nativas por ABI, com hash. |
| `cert_inventory` | — | Arquivos de assinatura e hashes. |
| `sdk_detect` | — | SDKs/frameworks conhecidos embutidos. |
| `entropy_scan` | — | Entropia por membro (sinal de pack/criptografia). |
| `obfuscation_hint` | — | Sinal de ofuscação por nomes curtos de classe. |
| `components_hint` | — | Intent actions e classes de componente (dicas). |
| `apk_diff` | — | Diff de membros entre dois APKs. |

### Descompilar (7)

| Ferramenta | Portão | O que faz |
|---|---|---|
| `jadx_decompile` | confirm=true | Descompila APK/DEX para Java com jadx. |
| `jadx_single_class` | confirm=true | Descompila uma classe com jadx. |
| `apktool_decode` | confirm=true | Decodifica APK (smali+recursos) com apktool. |
| `baksmali_disassemble` | confirm=true | Desmonta DEX para smali. |
| `aapt_badging` | confirm=true | Metadados do APK via aapt. |
| `aapt_permissions` | confirm=true | Permissões declaradas via aapt. |
| `apkanalyzer_manifest` | confirm=true | AndroidManifest legível via apkanalyzer. |

### Patch / rebuild / assinatura (9)

| Ferramenta | Portão | O que faz |
|---|---|---|
| `apktool_build` | confirm=true | Reconstrói APK de projeto apktool. |
| `zipalign_apk` | confirm=true | Alinha APK com zipalign. |
| `apksigner_sign` | confirm=true | Assina APK (senha só via variável de ambiente). |
| `apksigner_verify` | confirm=true | Verifica assinatura e mostra certificado. |
| `keystore_create` | confirm=true | Cria keystore de laboratório. |
| `extract_member` | confirm=true | Extrai um membro do APK para arquivo. |
| `repack_zip` | confirm=true | Reempacota APK removendo assinatura antiga. |
| `smali_patch` | confirm=true | Troca texto em smali/manifest com backup. |
| `byte_patch` | confirm=true | Patch de bytes numa cópia, hash antes/depois. |

### Frida (dinâmico) (6)

| Ferramenta | Portão | O que faz |
|---|---|---|
| `frida_templates` | — | Lista templates Frida de observação. |
| `frida_template` | — | Texto de um template Frida. |
| `frida_ps` | confirm=true | Processos/apps no aparelho via Frida. |
| `frida_spawn` | confirm=true | Sobe app com script Frida por N segundos. |
| `frida_attach` | confirm=true | Anexa script Frida a processo rodando. |
| `frida_write_template` | confirm=true | Escreve template Frida em arquivo. |

### Interceptação (mitm) (5)

| Ferramenta | Portão | O que faz |
|---|---|---|
| `mitm_parse_jsonl` | — | Resume fluxos mitm exportados em JSONL. |
| `mitm_capture` | confirm=true | Captura tráfego com mitmdump por N segundos. |
| `device_proxy_set` | confirm=true | Aponta proxy HTTP do aparelho. |
| `device_proxy_clear` | confirm=true | Limpa proxy HTTP do aparelho. |
| `mitm_cert_push` | confirm=true | Envia CA do mitm pro aparelho (instalar é manual). |

### Aparelho (adb) (15)

| Ferramenta | Portão | O que faz |
|---|---|---|
| `adb_devices` | confirm=true | Aparelhos conectados. |
| `adb_shell` | confirm=true | Comando shell no aparelho. |
| `adb_install` | confirm=true | Instala/reinstala APK. |
| `adb_uninstall` | confirm=true | Desinstala pacote. |
| `adb_pull` | confirm=true | Baixa arquivo do aparelho. |
| `adb_push` | confirm=true | Envia arquivo pro aparelho. |
| `adb_logcat` | confirm=true | Últimas linhas do logcat. |
| `adb_screencap` | confirm=true | Captura de tela do aparelho. |
| `adb_pm_list` | confirm=true | Pacotes instalados. |
| `adb_dumpsys_package` | confirm=true | Detalhes de um pacote instalado. |
| `adb_forward` | confirm=true | Redireciona porta local pro aparelho. |
| `adb_start_app` | confirm=true | Abre o app. |
| `adb_stop_app` | confirm=true | Força parada do app. |
| `adb_clear_data` | confirm=true | Limpa dados do app. |
| `adb_reboot` | confirm=true | Reinicia o aparelho. |

### Ambiente (2)

| Ferramenta | Portão | O que faz |
|---|---|---|
| `env_check` | — | Quais binários externos existem na máquina. |
| `setup_plan` | — | Como instalar os binários que faltam (nada é baixado). |

## Uso

```bash
pip install .                       # ou PYTHONPATH=src python3 -m kovantu_android_re.server
kovantu-android-re --list           # catálogo completo
kovantu-android-re apk_overview app.apk
kovantu-android-re permissions_risk app.apk
kovantu-android-re jadx_decompile app.apk out_dir            # só prévia (blocked)
kovantu-android-re jadx_decompile app.apk out_dir --confirm  # executa
kovantu-android-re adb_install app.apk --confirm
```

Como servidor MCP (stdio), registre no teu cliente:

```json
{
  "mcpServers": {
    "kovantu-android-re": {
      "command": "kovantu-android-re"
    }
  }
}
```

## Testes

APK/DEX sintéticos de laboratório + mocks de subprocesso — nenhum
binário externo, aparelho ou rede:

```bash
python3 tests/run_tests.py   # 26 testes
```

## Limites honestos (na cara)

- **Descompilar/patch dinâmico/aparelho exigem binário externo**
  (jadx, apktool, baksmali, aapt, apkanalyzer, apksigner, zipalign,
  keytool, frida-tools, mitmproxy, adb). Sem eles, a ferramenta
  devolve erro claro — não finge resultado. `env_check` mostra o que
  falta; `setup_plan` diz onde pegar na fonte oficial.
- **Frida e adb exigem aparelho/emulador** conectado e, no Frida,
  frida-server rodando no aparelho. Nada disso foi testado em
  aparelho real nesta versão: os wrappers são testados com mock
  (comando montado + portão), não contra hardware.
- **mitm**: `mitm_capture` grava o fluxo bruto; instalar a CA no
  aparelho é passo manual (a ferramenta só envia o arquivo e diz o
  caminho). App com pinning não vai abrir o tráfego só com proxy.
- **Templates Frida são de observação** (trace, listar classes,
  logar strings, hook nativo). Script pronto de bypass de proteção
  (root/pinning/assinatura) de app de terceiro fica de fora, de
  propósito — `detect_probe` mapeia onde a checagem mora; o que
  fazer com isso em app próprio é decisão de quem opera.
- Análise estática é textual/estrutural: string presente não prova
  comportamento em runtime. `manifest_scan`/`components_hint` leem a
  string pool; manifest exato é via apktool/aapt/apkanalyzer.
- `crypto_constants` detecta tabela conhecida e variante próxima do
  início da tabela; constante gerada em runtime não aparece.
- Teto de 64 MB por membro do APK (anti zip-bomb).
- Contagem honesta: são 65 ferramentas largas cobrindo os mesmos
  grupos dos servidores de 100+ micro-ferramentas — não é uma
  réplica comando a comando de nenhum projeto específico.

## Segurança

- Portão `confirm=true` em tudo que escreve, executa binário ou toca
  aparelho/rede; prévia auditável antes de qualquer execução.
- Segredos encontrados saem redigidos, nunca o valor.
- Nenhum download automático, nenhuma telemetria, nenhum update-check.
- Nome fora do registro é recusado pelo servidor.

## Origem

Inspirado no conceito de servidores MCP de engenharia reversa Android
(ex.: android-re-mcp, MIT). Implementação clean-room, identidade
própria, sem código copiado.

## Licença

MIT — ver [LICENSE](LICENSE).

## Como instalar

```bash
git clone https://github.com/LUANALSB/kovantu-android-re.git
cd kovantu-android-re
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/kovantu-android-re --list
```

Sem argumentos, sobe o servidor MCP para o agente de IA usar.
