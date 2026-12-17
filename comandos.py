"""
Executa comandos do sistema para o terminal da página web.

Como se liga ao resto: o servidor.py expõe as rotas /terminal/* e chama as funções daqui;
este arquivo não conhece o banco nem a captura. Funciona igual no Linux (sh) e no Windows (cmd).

Como funciona, em linguagem simples:
- cada comando vira um "trabalho" (id) que roda em segundo plano;
- a página pergunta de tempos em tempos "o que saiu de novo?" e mostra na hora (tempo real);
- o texto de saída fica guardado em memória, com limite, e some quando o programa fecha;
- o comando não recebe teclado (stdin vazio): programas que ficam esperando resposta são
  encerrados quando o tempo acaba;
- "cd pasta" é tratado aqui mesmo, porque cada comando roda em um processo novo.
"""
import itertools
import os
import signal
import subprocess
import sys
import time
from threading import Lock, Thread

TEMPO_PADRAO = 60                 # segundos até encerrar um comando que não termina
TEMPO_MAXIMO = 3600
LIMITE_SAIDA = 2 * 1024 * 1024    # bytes de texto guardados por comando
MAXIMO_TRABALHOS = 30             # trabalhos antigos terminados são esquecidos

WINDOWS = sys.platform.startswith("win")
_trabalhos = {}
_numeros = itertools.count(1)
_trava = Lock()


def codificacao_do_console():
    """Texto que o sistema usa na saída dos comandos (no Windows, a página de código do console)."""
    if WINDOWS:
        try:
            import ctypes
            return f"cp{ctypes.windll.kernel32.GetOEMCP()}"
        except Exception:
            return "cp850"
    return "utf-8"


def _usuario():
    """Nome do usuário que roda o programa (variáveis de ambiente primeiro; no Linux, o cadastro do sistema)."""
    nome = os.environ.get("USERNAME") or os.environ.get("USER")
    if nome:
        return nome
    try:
        import getpass
        return getpass.getuser()
    except Exception:       # alguns contêineres não têm usuário cadastrado
        return ""


def sistema():
    """Nome do sistema e do shell usado, para mostrar na página."""
    return {"sistema": "Windows" if WINDOWS else "Linux/Unix" if sys.platform != "darwin" else "macOS",
            "shell": "cmd.exe" if WINDOWS else "/bin/sh", "pasta_inicial": os.getcwd(),
            "usuario": _usuario()}


class Trabalho:
    """Um comando em execução (ou terminado) e o que ele já escreveu."""

    def __init__(self, comando, pasta, tempo):
        """Guarda o comando, a pasta, o tempo limite e começa com a saída vazia."""
        self.id = next(_numeros)
        self.comando, self.pasta = comando, pasta
        self.tempo = tempo
        self.texto = ""                 # tudo que saiu até agora
        self.cortado = False
        self.codigo = None              # None enquanto roda
        self.tempo_esgotado = False
        self.cancelado = False
        self.processo = None
        self.inicio = time.monotonic()
        self.fim = None

    def acrescentar(self, pedaco):
        """Adiciona texto à saída respeitando o limite de tamanho (marca 'cortado' se passar)."""
        if len(self.texto) + len(pedaco) > LIMITE_SAIDA:
            self.texto += pedaco[:max(0, LIMITE_SAIDA - len(self.texto))]
            self.cortado = True
        else:
            self.texto += pedaco

    def rodar(self):
        """Roda em uma thread: inicia o processo, lê a saída aos poucos e vigia o tempo."""
        opcoes = {"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, "stderr": subprocess.STDOUT,
                  "cwd": self.pasta, "shell": True}
        if WINDOWS:
            opcoes["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            opcoes["start_new_session"] = True      # permite encerrar o comando e seus filhos juntos
        try:
            self.processo = subprocess.Popen(self.comando, **opcoes)
        except OSError as erro:
            self.acrescentar(f"Não foi possível executar: {erro}\n")
            self.codigo, self.fim = 127, time.monotonic()
            return
        Thread(target=self._vigiar, daemon=True).start()
        codificacao = codificacao_do_console()
        while True:
            pedaco = self.processo.stdout.read1(4096)
            if not pedaco:
                break
            self.acrescentar(pedaco.decode(codificacao, "replace"))
        self.codigo = self.processo.wait()
        self.fim = time.monotonic()

    def _vigiar(self):
        """Encerra o comando se passar do tempo."""
        while self.processo.poll() is None:
            if time.monotonic() - self.inicio > self.tempo:
                self.tempo_esgotado = True
                self.encerrar()
                return
            time.sleep(0.2)

    def encerrar(self):
        """Mata o comando e tudo que ele iniciou."""
        if self.processo is None or self.processo.poll() is not None:
            return
        try:
            if WINDOWS:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(self.processo.pid)],
                               capture_output=True, timeout=10)
            else:
                os.killpg(self.processo.pid, signal.SIGKILL)
        except (OSError, subprocess.SubprocessError):
            self.processo.kill()


def _mudar_pasta(comando, pasta):
    """Trata 'cd' (devolve a nova pasta e uma mensagem de erro, se houver) ou None se não for cd."""
    partes = comando.strip().split(None, 1)
    if not partes or partes[0].lower() not in ("cd", "chdir") and not (WINDOWS and partes[0].lower() == "cd.."):
        return None
    destino = partes[1].strip().strip('"') if len(partes) > 1 else os.path.expanduser("~")
    if WINDOWS and destino.lower().startswith("/d"):
        destino = destino[2:].strip().strip('"')
    novo = os.path.abspath(os.path.join(pasta, os.path.expanduser(destino)))
    if not os.path.isdir(novo):
        return pasta, f"A pasta não existe: {novo}\n"
    return novo, ""


def iniciar(comando, pasta=None, tempo=TEMPO_PADRAO):
    """
    Começa a executar `comando` em `pasta`. Devolve {"id", "pasta"} (a pasta pode mudar com cd).
    Comandos vazios não fazem nada.
    """
    pasta = pasta if pasta and os.path.isdir(pasta) else os.getcwd()
    tempo = max(1, min(int(tempo), TEMPO_MAXIMO))
    trabalho = Trabalho(comando, pasta, tempo)
    mudanca = _mudar_pasta(comando, pasta)
    with _trava:
        _trabalhos[trabalho.id] = trabalho
        antigos = [i for i, t in _trabalhos.items() if t.codigo is not None]
        for i in antigos[:max(0, len(_trabalhos) - MAXIMO_TRABALHOS)]:
            del _trabalhos[i]
    if mudanca is not None:
        trabalho.pasta, trabalho.texto = mudanca[0], mudanca[1]
        trabalho.codigo, trabalho.fim = (1 if mudanca[1] else 0), time.monotonic()
    elif comando.strip():
        Thread(target=trabalho.rodar, daemon=True).start()
    else:
        trabalho.codigo, trabalho.fim = 0, time.monotonic()
    return {"id": trabalho.id, "pasta": trabalho.pasta}


def saida(id_, desde=0):
    """O que o comando escreveu a partir do caractere `desde`. None se o id não existe."""
    trabalho = _trabalhos.get(id_)
    if trabalho is None:
        return None
    texto = trabalho.texto
    return {"texto": texto[desde:], "posicao": len(texto), "terminou": trabalho.codigo is not None,
            "codigo": trabalho.codigo, "tempo_esgotado": trabalho.tempo_esgotado,
            "cancelado": trabalho.cancelado, "cortado": trabalho.cortado, "pasta": trabalho.pasta}


def cancelar(id_):
    """Encerra um comando em andamento. False se o id não existe."""
    trabalho = _trabalhos.get(id_)
    if trabalho is None:
        return False
    trabalho.cancelado = True
    trabalho.encerrar()
    return True


def encerrar_todos():
    """Chamado quando o programa fecha: não deixa comandos rodando para trás."""
    for trabalho in list(_trabalhos.values()):
        trabalho.encerrar()
