#!/usr/bin/env python3
"""Confere se os sites estão no ar e protegidos (workflows "No ar: ...").

    python3 scripts/monitorar.py https://vene.win
    ORIGEM=<IP do servidor> python3 scripts/monitorar.py https://vene.win   (direto no servidor)

Para cada site: `/health` e a página inicial respondem 200; a página e um
arquivo de /static têm os cabeçalhos de segurança (CSP com default-src 'self',
nosniff, HSTS, Permissions-Policy); o certificado HTTPS vale pelo menos mais 14
dias. Cada pedido tenta 3 vezes (20 s entre elas) antes de acusar.

Com ORIGEM, fala direto com o servidor (curl --resolve), com o mesmo nome e
certificado: a proteção contra robôs da Cloudflare responde 403 às máquinas do
GitHub. Usa o curl e a biblioteca padrão.
"""
import datetime
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

DIAS_MINIMOS = 14
problemas = []


def pedir(url, origem):
    """(status, cabeçalhos em minúsculas, corpo) com até 3 tentativas."""
    host = urlparse(url).hostname
    for tentativa in range(3):
        with tempfile.TemporaryDirectory() as pasta:
            corpo, cabecalhos = Path(pasta, "corpo"), Path(pasta, "cabecalhos")
            comando = ["curl", "-sS", "--max-time", "30", "-A", "Mozilla/5.0 (monitoramento)",
                       "-o", str(corpo), "-D", str(cabecalhos), "-w", "%{http_code}", url]
            if origem:
                comando[1:1] = ["--resolve", f"{host}:443:{origem}"]
            feito = subprocess.run(comando, capture_output=True, text=True)
            status = int(feito.stdout.strip() or 0) if feito.returncode == 0 else 0
            if status == 200 or tentativa == 2:
                texto = cabecalhos.read_text(encoding="latin-1") if cabecalhos.exists() else ""
                heads = {}
                for linha in texto.splitlines():
                    if ":" in linha:
                        nome, valor = linha.split(":", 1)
                        heads[nome.strip().lower()] = valor.strip()
                body = corpo.read_text(encoding="utf-8", errors="replace") if corpo.exists() else ""
                return status, heads, body
        time.sleep(20)
    return 0, {}, ""


def dias_do_certificado(host, origem):
    contexto = ssl.create_default_context()
    with socket.create_connection((origem or host, 443), timeout=20) as conexao:
        with contexto.wrap_socket(conexao, server_hostname=host) as tls:
            vence = tls.getpeercert()["notAfter"]
    data = datetime.datetime.strptime(vence, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    return (data - datetime.datetime.now(datetime.timezone.utc)).days


def conferir_cabecalhos(onde, heads, pagina):
    if "nosniff" not in heads.get("x-content-type-options", ""):
        problemas.append(f"{onde}: sem X-Content-Type-Options: nosniff")
    if not heads.get("permissions-policy"):
        problemas.append(f"{onde}: sem Permissions-Policy")
    if pagina:
        if "default-src 'self'" not in heads.get("content-security-policy", ""):
            problemas.append(f"{onde}: CSP sem default-src 'self'")
        if not heads.get("strict-transport-security"):
            problemas.append(f"{onde}: sem Strict-Transport-Security (HSTS)")


def conferir(site, origem):
    site = site.rstrip("/")
    host = urlparse(site).hostname
    status, _, _ = pedir(f"{site}/health", origem)
    if status != 200:
        problemas.append(f"{site}/health respondeu {status or 'nada'}")
    status, heads, body = pedir(f"{site}/", origem)
    if status != 200 or "<html" not in body.lower():
        problemas.append(f"{site}/ respondeu {status or 'nada'}")
    else:
        conferir_cabecalhos(f"{site}/", heads, pagina=True)
        estatico = next(iter(re.findall(r'(?:href|src)="(/static/[^"?#]+)', body)), None)
        if estatico:
            status, heads, _ = pedir(f"{site}{estatico}", origem)
            if status != 200:
                problemas.append(f"{site}{estatico} respondeu {status or 'nada'}")
            else:
                conferir_cabecalhos(f"{site}{estatico}", heads, pagina=False)
    try:
        dias = dias_do_certificado(host, origem)
        if dias < DIAS_MINIMOS:
            problemas.append(f"{host}: o certificado HTTPS vence em {dias} dias")
        print(f"{site}: certificado vale mais {dias} dias")
    except (OSError, ssl.SSLError, KeyError, ValueError) as erro:
        problemas.append(f"{host}: não consegui ler o certificado ({erro})")


def main():
    sites = sys.argv[1:]
    if not sites:
        sys.exit(__doc__)
    origem = os.environ.get("ORIGEM", "").strip() or None
    for site in sites:
        conferir(site, origem)
    if problemas:
        print(f"\n{len(problemas)} PROBLEMA(S):")
        for problema in problemas:
            print(" -", problema)
        sys.exit(1)
    print("\nTUDO OK")


if __name__ == "__main__":
    main()
