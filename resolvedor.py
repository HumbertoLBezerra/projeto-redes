"""
Traduz endereços IP em nomes com uma consulta DNS reversa (PTR) enviada ao
Cloudflare (1.1.1.1) ou ao Google (8.8.8.8). O resultado fica salvo no banco,
na tabela de endereços, e vale para todos os registros daquele IP. A cada nova
captura os nomes salvos são conferidos de novo.

Como se liga ao resto: o main.py liga o `atualizador` (uma thread); ele lê e grava a tabela de
endereços do banco.py. Os nomes aprendidos pelas respostas DNS (dnspassivo.py) valem mais e
não são sobrescritos por esta consulta reversa.
"""
import ipaddress
import random
import re
import socket
import struct
import time
from threading import Event, Thread

import banco

SERVIDORES = {"cloudflare": "1.1.1.1", "google": "8.8.8.8"}
PADRAO = "cloudflare"
PORTA_DNS = 53
PORTA_LOCAL = 53535          # porta fixa para a captura reconhecer e ignorar estas consultas
POR_RODADA = 40
ESPERA_NOVA_TENTATIVA = 60

# nomes técnicos que pertencem claramente a um único serviço
APELIDOS = {"1e100.net": "google.com"}
SEGUNDO_NIVEL = {"com", "net", "org", "gov", "edu", "co"}
NOME_VALIDO = re.compile(r"[A-Za-z0-9_.-]{1,253}")


def classificar(ip):
    """Rótulo para endereços que não são públicos (esses não são enviados ao DNS)."""
    if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", ip):    # MAC: não existe no DNS
        return "endereço MAC"
    e = ipaddress.ip_address(ip)
    for teste, rotulo in ((e.is_unspecified, "sem endereço"), (e.is_loopback, "esta máquina"),
                          (ip == "255.255.255.255", "broadcast"), (e.is_multicast, "multicast"),
                          (e.is_link_local, "link local"), (e.is_private, "rede local"),
                          (not e.is_global, "reservado")):
        if teste:
            return rotulo
    return None


def dominio(nome_completo):
    """"gru06s09-in-f14.1e100.net" -> "google.com"; "a.b.exemplo.com.br" -> "exemplo.com.br"."""
    partes = nome_completo.rstrip(".").lower().split(".")
    quantas = 3 if len(partes) > 2 and len(partes[-1]) == 2 and partes[-2] in SEGUNDO_NIVEL else 2
    base = ".".join(partes[-quantas:])
    return APELIDOS.get(base, base)


# ---------------------------------------------------------------- protocolo DNS

def montar_pergunta(numero, nome):
    """Monta os bytes de uma pergunta DNS do tipo PTR (nome do IP) com o número de identificação dado."""
    rotulos = b"".join(bytes([len(p)]) + p.encode("ascii") for p in nome.split("."))
    return struct.pack("!6H", numero, 0x0100, 1, 0, 0, 0) + rotulos + b"\0" + struct.pack("!2H", 12, 1)


def ler_nome(dados, posicao):
    """Lê um nome (com a compressão do DNS). Devolve (nome, posição seguinte)."""
    partes, depois, saltos = [], None, 0
    while True:
        if posicao >= len(dados):
            raise ValueError("resposta incompleta")
        tamanho = dados[posicao]
        if tamanho & 0xC0 == 0xC0:
            if posicao + 1 >= len(dados) or saltos > 20:
                raise ValueError("ponteiro inválido")
            depois = depois or posicao + 2
            posicao = ((tamanho & 0x3F) << 8) | dados[posicao + 1]
            saltos += 1
        elif tamanho == 0:
            return ".".join(partes), depois or posicao + 1
        else:
            partes.append(dados[posicao + 1:posicao + 1 + tamanho].decode("ascii", "replace"))
            posicao += 1 + tamanho


def ler_resposta(dados):
    """Devolve (número, nome perguntado, resultado): o nome, "" se não há, None se o servidor falhou."""
    if len(dados) < 12:
        raise ValueError("resposta curta")
    numero, sinais, perguntas, respostas = struct.unpack_from("!4H", dados)
    if not sinais & 0x8000 or perguntas != 1:
        raise ValueError("não é uma resposta")
    pergunta, posicao = ler_nome(dados, 12)
    posicao += 4
    codigo = sinais & 0x000F
    if codigo == 3:                       # o nome não existe
        return numero, pergunta, ""
    if codigo != 0 or sinais & 0x0200:    # erro ou resposta cortada
        return numero, pergunta, None
    nomes = []
    for _ in range(respostas):
        _, posicao = ler_nome(dados, posicao)
        if posicao + 10 > len(dados):
            raise ValueError("resposta incompleta")
        tipo, _, _, tamanho = struct.unpack_from("!2HIH", dados, posicao)
        posicao += 10
        if tipo == 12:
            nome = ler_nome(dados, posicao)[0]
            if NOME_VALIDO.fullmatch(nome):   # descarta nomes com caracteres estranhos
                nomes.append(nome.lower())
        posicao += tamanho
    return numero, pergunta, min(nomes) if nomes else ""


def consultar(ips, servidor, porta=PORTA_DNS, espera=2.0):
    """{ip: nome ou ""} para os IPs que tiveram resposta."""
    resultado = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind(("", PORTA_LOCAL))
        except OSError:
            pass
        try:
            s.connect((servidor, porta))      # só aceita respostas desse servidor
            pendentes = {}
            for ip, numero in zip(ips, random.SystemRandom().sample(range(65536), len(ips))):
                reverso = ipaddress.ip_address(ip).reverse_pointer
                pendentes[numero] = (ip, reverso)
                s.send(montar_pergunta(numero, reverso))
            limite = time.monotonic() + espera
            while pendentes and (resta := limite - time.monotonic()) > 0:
                s.settimeout(resta)
                try:
                    numero, pergunta, nome = ler_resposta(s.recv(4096))
                except ValueError:
                    continue
                if numero in pendentes and pergunta.lower() == pendentes[numero][1]:
                    ip = pendentes.pop(numero)[0]
                    if nome is not None:
                        resultado[ip] = nome
        except OSError:                       # tempo esgotado, rede fora, porta recusada
            pass
    return resultado


# ---------------------------------------------------------------- atualização do banco

class Atualizador(Thread):
    """Roda junto do servidor: resolve endereços novos e confere os salvos a cada captura."""

    def __init__(self):
        """Prepara o contador de nomes alterados e o controle de endereços adiados."""
        super().__init__(daemon=True)
        self.parar = Event()
        self.alterados = 0
        self.sem_resposta = False
        self.erro = None
        self._inicio = None
        self._adiados = {}

    def run(self):
        """Laço da thread: faz uma rodada, espera um pouco e repete até o programa fechar."""
        espera = 0.5
        while not self.parar.wait(espera):
            try:
                espera = 0.2 if self.passo() else 1.5
                self.erro = None
            except Exception as erro:         # nunca derruba o programa
                self.erro, espera = str(erro), 5

    def passo(self):
        """Processa uma rodada e devolve quantos endereços foram atualizados."""
        conn = banco.conectar()
        try:
            escolha = banco.ler_config(conn, "dns", PADRAO)
            if escolha not in SERVIDORES:
                return 0
            inicio = banco.marcas(conn).get("inicio", 0)
            if inicio != self._inicio:        # nova captura: recomeça a contagem
                self._inicio, self.alterados, self._adiados = inicio, 0, {}
            pendentes = conn.execute(
                "SELECT id, ip, nome_completo, verificado FROM enderecos "
                "WHERE fonte = 0 AND (verificado IS NULL OR verificado < ?) "
                "ORDER BY verificado IS NOT NULL, id LIMIT 2000", (inicio,)).fetchall()

            agora = time.monotonic()
            locais, publicos = [], []
            for linha in pendentes:
                if self._adiados.get(linha[0], 0) > agora:
                    continue
                rotulo = classificar(linha[1])
                if rotulo:
                    locais.append((rotulo, None, linha[0]))
                elif len(publicos) < POR_RODADA:
                    publicos.append(linha)

            respostas = consultar([l[1] for l in publicos], SERVIDORES[escolha], PORTA_DNS) if publicos else {}
            if publicos:
                self.sem_resposta = not respostas
            novos = []
            for numero, ip, anterior, verificado in publicos:
                if ip not in respostas:       # sem resposta: mantém o nome salvo e tenta depois
                    self._adiados[numero] = agora + ESPERA_NOVA_TENTATIVA
                    continue
                completo = respostas[ip] or None
                if verificado is not None and completo != anterior:
                    self.alterados += 1
                novos.append((dominio(completo) if completo else "", completo, numero))

            atualizacoes = locais + novos
            if atualizacoes:
                momento = time.time_ns() // 1000
                with conn:
                    conn.executemany(
                        f"UPDATE enderecos SET nome = ?, nome_completo = ?, verificado = {momento} WHERE id = ? AND fonte = 0",
                        atualizacoes)
            return len(atualizacoes)
        finally:
            conn.close()

    def situacao(self, conn):
        """Resumo para a tela: servidor escolhido, nomes encontrados, pendentes e alterados."""
        inicio = banco.marcas(conn).get("inicio", 0)
        com_nome, pendentes = conn.execute(
            "SELECT COUNT(nome_completo), COALESCE(SUM(fonte = 0 AND (verificado IS NULL OR verificado < ?)), 0) "
            "FROM enderecos", (inicio,)).fetchone()
        return {"servidor": banco.ler_config(conn, "dns", PADRAO), "com_nome": com_nome,
                "pendentes": pendentes, "alterados": self.alterados,
                "sem_resposta": self.sem_resposta, "erro": self.erro}


atualizador = Atualizador()
