"""Servidor MCP (stdio, JSON-RPC) + CLI.

Estática roda direto. Ferramenta externa/destrutiva só executa com
confirm=true; sem isso devolve a prévia do que rodaria. Nome fora do
registro é recusado.
"""
from __future__ import annotations

import json
import sys

from .registry import TOOLS, call, schema

VERSION = "0.2.0"


def handle(req: dict) -> dict | None:
    method, rid = req.get("method"), req.get("id")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "kovantu-android-re", "version": VERSION}}
    elif method == "tools/list":
        result = {"tools": [schema(n) for n in TOOLS]}
    elif method == "tools/call":
        name = req["params"]["name"]
        if name not in TOOLS:
            return {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32602,
                              "message": f"ferramenta recusada (fora do registro): {name}"}}
        try:
            out = call(name, req["params"].get("arguments", {}))
        except Exception as exc:  # erro vira resposta, não derruba o servidor
            out = {"error": f"{type(exc).__name__}: {exc}"}
        result = {"content": [{"type": "text",
                               "text": json.dumps(out, ensure_ascii=False)}]}
    elif rid is None:
        return None
    else:
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": f"método desconhecido: {method}"}}
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _parse_cli(argv: list[str]) -> tuple[str, dict]:
    """CLI: ferramenta [posicionais...] [chave=valor...] [--confirm]"""
    name, rest = argv[0], argv[1:]
    _, _, args, _, _ = TOOLS[name]
    required = [a for a in args if not a.startswith("?")]
    given: dict = {}
    positional = []
    for token in rest:
        if token == "--confirm":
            given["confirm"] = True
        elif "=" in token and not token.startswith("="):
            key, value = token.split("=", 1)
            given[key] = value
        else:
            positional.append(token)
    for key, value in zip(required, positional):
        given.setdefault(key, value)
    # tipos: integer/boolean vindos como texto
    for arg, typ in args.items():
        key = arg.lstrip("?")
        if key in given and isinstance(given[key], str):
            if typ == "integer":
                given[key] = int(given[key])
            elif typ == "boolean":
                given[key] = given[key].lower() in ("true", "1", "sim")
    return name, given


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("--list", "list"):
        for name, (_, group, _, gated, desc) in TOOLS.items():
            print(f"{name:24} [{group}]{' [confirm]' if gated else ''} {desc}")
        print(f"\n{len(TOOLS)} ferramentas")
        return 0
    if argv and argv[0] in TOOLS:
        name, given = _parse_cli(argv)
        print(json.dumps(call(name, given), ensure_ascii=False, indent=2))
        return 0
    if argv:
        print("uso: kovantu-android-re [--list | <ferramenta> [args] [--confirm]]"
              "  # sem args = servidor MCP", file=sys.stderr)
        return 2
    for line in sys.stdin:
        if line.strip():
            resp = handle(json.loads(line))
            if resp is not None:
                print(json.dumps(resp), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
