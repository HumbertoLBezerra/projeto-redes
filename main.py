"""
Wyrmwatch - ponto de partida do programa (é este arquivo que você executa).

O que faz, na ordem: detecta o sistema (ambiente.py), pergunta o IP onde hospedar o painel,
prepara o banco (banco.py), liga o trabalho de nomes DNS (resolvedor.py), sobe o servidor web
(servidor.py), abre o navegador e fica ouvindo comandos digitados neste terminal.

Mapa de como os arquivos se ligam:

    main.py ──► ambiente.py      terminal, sudo, navegador, fechar com o terminal
            ├─► recursos.py      onde ficam páginas, banco e logs (normal ou executável)
            ├─► servidor.py ───► captura.py ──► (processo separado) lê a placa de rede
            │        │                 │            └─► protocolos.py (o que é protocolo/serviço)
            │        │                 └─► dnspassivo.py (aprende nomes pelas respostas DNS)
            │        ├─► banco.py  (SQLite comprimido: tudo grava e lê por aqui)
            │        ├─► resolvedor.py (nomes por consulta reversa, se não houver resposta DNS vista)
            │        └─► static/ (as páginas que o navegador mostra)
            └─► comandos.py      encerra comandos do terminal ao fechar

Rodando como executável (extras/executavel/construir.py), tudo isso vem empacotado em um arquivo só.
"""
import argparse
import ipaddress
import multiprocessing
import os
import secrets
import socket
import sys
import time
import traceback
from getpass import getpass
from threading import Event, Thread

import uvicorn

import ambiente
import banco
import comandos
import recursos
from resolvedor import atualizador
from captura import parar_captura, status_captura
from servidor import app, configurar_acesso, definir_encerramento

# Formatação de texto no terminal
os.system("") #Serve para o terminal aceitar a formatação em algumas versões do windows 10 e inferiores
COR_IP = "\033[1;96m"      # Negrito + Ciano 
COR_PORTA = "\033[1;93m"   # Negrito + Amarelo 
COR_ERRO = "\033[1;91m"    # Negrito + Vermelho 
NORMAL = "\033[0m"
PORTA = 8000
LOCAL = "127.0.0.1"

# Portas na faixa 1024-49151 bloqueadas por pertencerem a bancos de dados (MySQL/Postgres)
# ou serem rejeitadas por navegadores modernos por segurança (erro ERR_UNSAFE_PORT:
# H.323, PPTP, NFS, SIP, X11, SANE, IRC e Amanda).
PORTAS_BLOQUEADAS = {
    1719, 1720, 1723, 2049, 3306, 3659, 4045, 5060, 5061,
    5432, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6697, 10080,
}


def validar_ip(texto):
    """Devolve o IP escolhido (vazio = localhost). Levanta ValueError se não servir."""
    ip = texto.strip() or LOCAL
    if ip.lower() == "localhost":
        ip = LOCAL

    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        raise ValueError(f"'{COR_ERRO}{ip}{NORMAL}' não é um endereço IPv4 válido") from None

    return ip


def escolher_ip(informado):
    """Devolve o IP a usar: o de --ip ou o que a pessoa digitar (repete a pergunta se for inválido)."""
    if informado is not None:  # veio por --ip
        try:
            return validar_ip(informado)
        except ValueError as erro:
            sys.exit(str(erro))

    while True:
        try:
            texto = input(f"IP onde o painel será hospedado ({COR_IP}Enter = localhost{NORMAL}): ")
        except EOFError:  # sem teclado, como em um serviço
            texto = ""
        try:
            return validar_ip(texto)
        except ValueError as erro:
            print(f"{erro}\n")
            if not sys.stdin.isatty():
                sys.exit(1)


def validar_porta(texto, ip):
    """Devolve a porta escolhida (vazio = 8000). Levanta ValueError se não servir."""
    entrada = str(texto).strip()
    if not entrada:
        porta = PORTA
    elif not entrada.isdigit():
        raise ValueError(f"'{COR_ERRO}{entrada}{NORMAL}' não é uma porta válida (digite apenas números)")
    else:
        porta = int(entrada)

    if not (1024 <= porta <= 49151):
        raise ValueError(f"Porta {COR_ERRO}{porta}{NORMAL} fora da faixa permitida (use um número entre 1024 e 49151)")

    if porta in PORTAS_BLOQUEADAS:
        raise ValueError(f"A porta {COR_ERRO}{porta}{NORMAL} é reservada para serviços de rede ou bloqueada pelos navegadores")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as teste:
        if os.name != "nt":
            teste.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            teste.bind((ip, porta))
        except OSError as erro:
            raise ValueError(f"Não é possível usar {COR_IP}{ip}{NORMAL}:{COR_PORTA}{porta}{NORMAL} nesta máquina ({COR_ERRO}{erro}{NORMAL})") from None

    return porta


def escolher_porta(informado, ip):
    """Devolve a porta a usar: a de --porta ou a que a pessoa digitar (repete a pergunta se for inválido)."""
    if informado is not None:
        try:
            return validar_porta(informado, ip)
        except ValueError as erro:
            sys.exit(str(erro))

    while True:
        try:
            print("Porta onde o painel será hospedado (faixa válida: 1024 a 49151)")
            texto = input(f"(Enter = {COR_PORTA}Padrão: 8000{NORMAL}. Altere caso já esteja em uso ou seja necessária uma porta específica.): ")
        except EOFError:  # sem teclado, como em um serviço
            texto = ""
        try:
            return validar_porta(texto, ip)
        except ValueError as erro:
            print(f"{erro}\n")
            if not sys.stdin.isatty():
                sys.exit(1)


def escolher_senha():
    """Fora do localhost qualquer um na rede alcança o painel, então há senha."""
    senha = os.environ.get("WYRMWATCH_SENHA", "")
    if not senha and sys.stdin.isatty():
        senha = getpass("Crie uma senha de acesso (Enter = gerar uma): ")
    if not senha:
        senha = secrets.token_urlsafe(9)
        print(f"Senha gerada: {senha}")
    return senha


def main():
    """Pergunta o IP e a porta, prepara o banco, sobe o painel, abre o navegador e espera o fim."""
    opcoes = argparse.ArgumentParser(description="Wyrmwatch")
    opcoes.add_argument("--ip", help="IP onde hospedar o painel (pula a pergunta)")
    opcoes.add_argument("--porta", help="Porta a ser utilizada (pula a pergunta)")
    opcoes.add_argument("--sem-navegador", action="store_true", help="não abre o navegador")
    opcoes.add_argument("--sem-terminal", action="store_true",
                        help="desliga a execução de comandos pela página Terminal")
    opcoes.add_argument("--terminal-remoto", action="store_true",
                        help="libera os comandos da página Terminal também para outras máquinas da rede (exige a senha)")
    args = opcoes.parse_args()
    # Primeiro a "arrumação" do ambiente: terminal, permissão de administrador e IP/porta/senha.

    if recursos.EMPACOTADO:          # executável aberto por duplo clique: garante um terminal
        ambiente.abrir_em_terminal()
    ambiente.oferecer_sudo()         # Linux: a captura exige administrador

    ip = escolher_ip(args.ip)
    porta = escolher_porta(args.porta, ip)
    senha = None if ip == LOCAL else escolher_senha()
    configurar_acesso(ip, senha, False if args.sem_terminal else True if args.terminal_remoto else None)

    # Daqui para baixo é só montar e avisar o endereço do painel.
    endereco = f"http://{LOCAL if ip == '0.0.0.0' else ip}:{porta}"
    if ip == "0.0.0.0":
        print(f"Painel disponível em todos os IPs desta máquina, na porta {porta}")
    print(f"Wyrmwatch em {endereco}")
    if senha:
        print("No navegador, use qualquer nome de usuário e a senha de acesso.")
        print("Atenção: a conexão é HTTP, sem criptografia. Use apenas em rede confiável.")

    # Banco e nomes DNS: o banco antigo (se houver) é convertido antes de qualquer captura começar.
    print("Preparando o banco...")
    texto_sistema, aviso_sistema = ambiente.descrever_sistema()
    print(texto_sistema)
    if aviso_sistema:
        print("ERRO:", aviso_sistema)
        print("O painel abre mesmo assim, mas a captura só funciona depois de instalar o Npcap.")
        if not args.sem_navegador:
            ambiente.abrir_navegador("https://npcap.com/#download")
    banco.conectar(print).close()      # converte bancos antigos antes de qualquer captura
    atualizador.start()           # traduz os IPs em nomes enquanto o programa roda

    # Em vez de uvicorn.run(), criamos o Server à mão: assim dá para mandar ele parar (should_exit)
    # quando o botão Encerrar, o comando 'sair' ou o fechamento do terminal pedirem.
    servidor = uvicorn.Server(uvicorn.Config(app, host=ip, port=porta, log_level="warning", timeout_graceful_shutdown=3))
    terminou = Event()                # marcado quando a limpeza final acaba

    def encerrar():
        """Pede ao servidor web para desligar (usado pelo botão Encerrar, pelo terminal e ao fechar a janela)."""
        servidor.should_exit = True

    definir_encerramento(encerrar)    # o botão Encerrar do painel chama isto
    ambiente.sair_ao_fechar_terminal(encerrar, terminou)

    if not args.sem_navegador:
        ambiente.abrir_quando_pronto(endereco, ip, porta)
    print(f"Pronto! O painel está no ar em {endereco}. Deixe esta janela aberta.")
    if sys.stdin is not None and sys.stdin.isatty():
        print("Digite 'sair' e Enter para encerrar, ou 'ajuda' para ver os comandos. Fechar esta janela também encerra.")
        Thread(target=ambiente.ouvir_comandos, args=(endereco, encerrar, parar_captura, status_captura),
               daemon=True).start()
    # servidor.run() só volta quando o programa for encerrado; o bloco finally faz a limpeza.
    try:
        servidor.run()
    finally:
        atualizador.parar.set()
        parar_captura()
        comandos.encerrar_todos()       # nenhum comando da página Terminal fica rodando para trás
        limite = time.monotonic() + 10
        while status_captura()["capturando"] and time.monotonic() < limite:
            time.sleep(0.1)
        print("Wyrmwatch encerrado. Os dados continuam salvos no banco.")
        terminou.set()


if __name__ == "__main__":
    multiprocessing.freeze_support()  # necessário no executável: o processo de captura reabre este programa
    try:
        main()
    except SystemExit as fim:         # sys.exit("mensagem") dos erros de partida
        ambiente.terminar(fim.code)
    except BaseException:
        traceback.print_exc()
        ambiente.terminar(1)
    ambiente.terminar(0)
