"""
Tudo o que o programa faz para conviver com o sistema onde roda: abrir o navegador,
abrir um terminal quando o executável é iniciado por duplo clique, pedir permissão de
administrador, aceitar comandos digitados e fechar em ordem quando o terminal fecha.

Como se liga ao resto: só o main.py chama as funções daqui; nada de captura ou banco.
"""
import os
import shutil
import socket
import subprocess
import sys
import time
import webbrowser
from threading import Event, Thread

import recursos

LINUX = sys.platform.startswith("linux")
VARIAVEIS_DA_SESSAO = ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
TERMINAIS = (                      # (programa, argumentos antes do comando)
    ("x-terminal-emulator", ["-e"]), ("gnome-terminal", ["--"]), ("konsole", ["-e"]),
    ("xfce4-terminal", ["-x"]), ("mate-terminal", ["-x"]), ("xterm", ["-e"]),
)
AJUDA = """Comandos (digite e aperte Enter):
  status   mostra o endereço e se há captura em andamento
  abrir    abre o painel no navegador
  parar    para a captura em andamento
  sair     encerra o programa
  ajuda    mostra esta lista
Ctrl+C também encerra, e fechar esta janela faz o mesmo."""


def descrever_sistema():
    """
    Diz em uma frase em que sistema o programa está e como a captura vai funcionar nele.
    Devolve (texto, aviso ou None). O programa escolhe sozinho o caminho certo:
    Linux = leitura direta do kernel; Windows/macOS = Scapy (no Windows precisa do Npcap).
    """
    import platform
    nome = f"{platform.system()} {platform.release()}"
    if sys.platform.startswith("linux"):
        return f"Sistema: {nome}. Captura direta pelo kernel (AF_PACKET).", None
    if sys.platform.startswith("win"):
        pasta = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        tem_npcap = any(os.path.exists(os.path.join(pasta, p)) for p in ("Npcap", "wpcap.dll"))
        aviso = None if tem_npcap else ("Não encontrei o Npcap, que o Windows precisa para capturar pacotes. "
                                        "Instale em https://npcap.com (marque o modo compatível com WinPcap).")
        return f"Sistema: {nome}. Captura pelo Scapy com Npcap.", aviso
    return f"Sistema: {nome}. Captura pelo Scapy (libpcap).", None


def comando_proprio():
    """Lista com o comando que reinicia este mesmo programa, com os mesmos argumentos."""
    if recursos.EMPACOTADO:
        return [sys.executable, *sys.argv[1:]]
    return [sys.executable, os.path.abspath(sys.argv[0]), *sys.argv[1:]]


def tem_tela():
    """Há ambiente gráfico para abrir uma janela? (no Windows, sempre)"""
    return not LINUX or bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def abrir_em_terminal():
    """
    No Linux, um executável aberto por duplo clique não tem terminal. Esta função
    reinicia o programa dentro de uma janela de terminal e não volta. Se não houver
    terminal ou tela, devolve False e o programa segue como está.
    """
    if (not LINUX or sys.stdin is None or sys.stdin.isatty() or not tem_tela()
            or os.environ.get("WYRMWATCH_TERMINAL")):
        return False
    roteiro = ('"$@"; codigo=$?; if [ "$codigo" -ne 0 ]; then echo; '
               'echo "O programa terminou com erro ($codigo). Aperte Enter para fechar."; read resposta; fi')
    comando = ["sh", "-c", roteiro, "sh", *comando_proprio()]
    for programa, opcao in TERMINAIS:
        caminho = shutil.which(programa)
        if caminho:
            os.environ["WYRMWATCH_TERMINAL"] = "1"      # evita abrir terminais em cadeia
            os.execv(caminho, [caminho, *opcao, *comando])
    return False


def oferecer_sudo():
    """
    No Linux a captura exige administrador. Se não for o caso, pergunta se pode
    reiniciar com sudo; ao aceitar, o programa é substituído e não volta.
    """
    if (not LINUX or os.geteuid() == 0 or sys.stdin is None or not sys.stdin.isatty() or shutil.which("sudo") is None
            or os.environ.get("WYRMWATCH_SEM_SUDO")):
        return
    print("A captura de pacotes precisa de permissão de administrador.")
    try:
        resposta = input("Reiniciar com sudo agora? [S/n] ").strip().lower()
    except EOFError:
        resposta = "n"
    if resposta in ("n", "nao", "não"):
        print("Seguindo sem administrador: o painel abre, mas a captura vai recusar.")
        return
    preservar = [v for v in (*VARIAVEIS_DA_SESSAO, "WYRMWATCH_SENHA", "WYRMWATCH_TERMINAL", "WYRMWATCH_DADOS")
                 if v in os.environ]
    argumentos = ["sudo"] + ([f"--preserve-env={','.join(preservar)}"] if preservar else []) + comando_proprio()
    os.execvp("sudo", argumentos)


def abrir_navegador(url):
    """Abre o painel no navegador padrão. Sob sudo, abre pelo usuário que chamou o sudo."""
    try:
        dono = os.environ.get("SUDO_USER")
        if LINUX and os.geteuid() == 0 and dono and dono != "root":
            sessao = [f"{v}={os.environ[v]}" for v in VARIAVEIS_DA_SESSAO if v in os.environ]
            subprocess.Popen(["sudo", "-u", dono, "env", *sessao, "xdg-open", url],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        return webbrowser.open(url)
    except Exception:
        return False


def abrir_quando_pronto(url, ip, porta, espera=20):
    """Espera o servidor aceitar conexões e então abre o navegador (sem travar a partida)."""
    def tarefa():
        """Fica tentando conectar na porta do painel; quando responde, abre o navegador."""
        host = "127.0.0.1" if ip == "0.0.0.0" else ip
        limite = time.monotonic() + espera
        while time.monotonic() < limite:
            try:
                socket.create_connection((host, porta), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.2)
        else:
            return
        if not abrir_navegador(url):
            print(f"Não consegui abrir o navegador sozinho. Acesse {url}")
    Thread(target=tarefa, daemon=True).start()


def ouvir_comandos(url, encerrar, parar_captura, status):
    """
    Lê o que a pessoa digita no terminal enquanto o programa roda. Os três últimos
    argumentos são funções do main.py, para este módulo não depender do servidor.
    """
    while True:
        try:
            linha = input().strip().lower()
        except (EOFError, OSError):         # terminal fechado
            return
        if linha in ("sair", "encerrar", "exit", "quit"):
            print("Encerrando...")
            encerrar()
            return
        if linha == "status":
            s = status()
            estado = "capturando" if s["capturando"] else "parada"
            print(f"Painel em {url}. Captura {estado}; {s['pacotes_capturados']} pacotes na captura atual.")
        elif linha == "abrir":
            if not abrir_navegador(url):
                print(f"Não consegui abrir o navegador sozinho. Acesse {url}")
        elif linha == "parar":
            print("Captura parada." if parar_captura() else "Não há captura em andamento.")
        elif linha in ("ajuda", "help", "?"):
            print(AJUDA)
        elif linha:
            print(f"Comando desconhecido: {linha}. Digite ajuda.")


def terminar(codigo=0):
    """
    Sai de uma vez, sem esperar a thread que lê o teclado (ela fica presa em input()
    e travaria o fim normal do Python). Texto em 'codigo' é mensagem de erro.
    """
    if isinstance(codigo, str):
        print(codigo, file=sys.stderr)
        codigo = 1
    for saida in (sys.stdout, sys.stderr):
        try:
            saida.flush()
        except Exception:
            pass
    os._exit(codigo or 0)


def sair_ao_fechar_terminal(encerrar, terminou):
    """
    Faz o programa encerrar em ordem quando a janela do terminal é fechada.
    Linux: fechar o terminal envia SIGHUP. Windows: o sistema avisa pelo evento de
    fechamento e dá cerca de 5 segundos; 'terminou' é marcado quando a limpeza acaba.
    """
    import signal
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, lambda *_: encerrar())
    if os.name == "nt":
        try:
            import ctypes
            tipo = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

            def tratar(evento):
                """Chamada pelo Windows quando o console vai fechar: avisa o programa para encerrar direito."""
                if evento in (2, 5, 6):          # fechar janela, sair da sessão, desligar
                    encerrar()
                    terminou.wait(4.5)
                    return 1
                return 0

            sair_ao_fechar_terminal.gancho = tipo(tratar)       # guarda para não ser descartado
            ctypes.windll.kernel32.SetConsoleCtrlHandler(sair_ao_fechar_terminal.gancho, True)
        except Exception:
            pass
