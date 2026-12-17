"""
Captura em um processo separado, para o servidor web não disputar tempo com ela.
No Linux lê direto do kernel; nos outros sistemas usa o Scapy (Npcap no Windows).

Como se liga ao resto: o servidor.py chama iniciar_captura/parar_captura/status_captura;
o processo de captura usa protocolos.py para classificar, dnspassivo.py para aprender nomes
das respostas DNS e banco.py para gravar. A parte que lê a placa roda em outro processo
para não competir com o servidor web pelo interpretador Python.
"""
import multiprocessing
import signal
import socket
import struct
import sys
import time
from collections import deque
from pathlib import Path
from queue import Empty
from threading import Lock, Thread

import banco
import dnspassivo
import resolvedor
from protocolos import (ARP, CODIGO, COM_PORTAS, NUMEROS_IP, OUTRO, SERVICOS, TCP, TIPOS_ETHERNET,
                        UDP, _SERVICOS, interpretar_filtros, servico)

INTERVALO = 0.5
CABECALHO = 96                  # bytes guardados de cada pacote
LEITURA = 1500                  # bytes lidos do sistema: o suficiente para ler uma resposta DNS inteira
SO_TIMESTAMPNS = 35             # Linux: horário em que o sistema recebeu o pacote
BUFFER_KERNEL = 64 * 1024 * 1024

EXTENSOES_IPV6 = (0, 43, 44, 60)
DNS_PROPRIO = frozenset(socket.inet_aton(ip) for ip in resolvedor.SERVIDORES.values())


def decodificar(dados, enlace="Ether"):
    """
    Retorna (origem, destino, protocolo, porta_origem, porta_destino).
    Endereços: 4 bytes (IPv4), 16 (IPv6) ou 6 (MAC, para quadros sem IP como LLDP/STP).
    No ARP, os endereços são os IPs de quem pergunta e de quem é procurado.
    """
    tipo, inicio, macs = None, 0, (None, None)

    if enlace == "Ether" and len(dados) >= 14:
        tipo, inicio = struct.unpack_from("!H", dados, 12)[0], 14
        macs = (bytes(dados[6:12]), bytes(dados[0:6]))     # origem, destino
        if tipo == 0x8100 and len(dados) >= 18:  # VLAN
            tipo, inicio = struct.unpack_from("!H", dados, 16)[0], 18
        if tipo < 0x600 and len(dados) > inicio and dados[inicio] == 0x42:
            return macs[0], macs[1], CODIGO["STP"], None, None
    elif enlace == "Loopback" and len(dados) >= 4:
        familia = struct.unpack_from("=I", dados)[0]
        tipo = {2: 0x0800, 23: 0x86DD, 24: 0x86DD, 28: 0x86DD, 30: 0x86DD}.get(familia)
        inicio = 4
    elif enlace in ("IP", "IPv6") and dados:
        tipo = {4: 0x0800, 6: 0x86DD}.get(dados[0] >> 4)

    ip = dados[inicio:]

    if tipo == 0x0800 and len(ip) >= 20:
        protocolo = NUMEROS_IP.get(ip[9], OUTRO)
        origem, destino = bytes(ip[12:16]), bytes(ip[16:20])
        portas = (ip[0] & 0x0F) * 4
        fragmento = struct.unpack_from("!H", ip, 6)[0] & 0x1FFF
    elif tipo == 0x86DD and len(ip) >= 40:
        origem, destino = bytes(ip[8:24]), bytes(ip[24:40])
        proximo, portas, fragmento = ip[6], 40, 0
        while proximo in EXTENSOES_IPV6 and len(ip) >= portas + 8:
            if proximo == 44:
                fragmento = struct.unpack_from("!H", ip, portas + 2)[0] >> 3
                comprimento = 8
            else:
                comprimento = (ip[portas + 1] + 1) * 8
            proximo, portas = ip[portas], portas + comprimento
        protocolo = NUMEROS_IP.get(proximo, OUTRO)
    elif tipo == 0x0806 and len(ip) >= 28 and ip[4] == 6 and ip[5] == 4:
        # ARP: cabeçalho de 8 bytes, MAC de quem envia (6), IP dele (4), MAC alvo (6), IP alvo (4)
        return bytes(ip[14:18]), bytes(ip[24:28]), ARP, None, None
    else:
        return macs[0], macs[1], TIPOS_ETHERNET.get(tipo, OUTRO), None, None

    if protocolo in COM_PORTAS and not fragmento and len(ip) >= portas + 4:
        return (origem, destino, protocolo) + struct.unpack_from("!HH", ip, portas)

    return origem, destino, protocolo, None, None


def preparar_filtro(protocolo=None, ip=None, porta=None, ignorar_porta=None, servico_=None, sem_duplicados=False):
    """
    Valida os filtros de captura.
    Aceita múltiplos IPs, portas, protocolos e serviços separados por vírgula.
    """
    enderecos = set()
    if ip:
        for valor in ip.split(","):
            valor = valor.strip()
            if not valor:
                continue
            familia = socket.AF_INET6 if ":" in valor else socket.AF_INET
            try:
                enderecos.add(socket.inet_pton(familia, valor))
            except OSError:
                raise ValueError(f"Endereço IP inválido: {valor}") from None

    portas = set()
    if porta is not None:
        for valor in str(porta).split(","):
            valor = valor.strip()
            if not valor:
                continue
            try:
                numero = int(valor)
            except ValueError:
                raise ValueError(f"Porta inválida: {valor}") from None
            if not 1 <= numero <= 65535:
                raise ValueError(f"Porta inválida: {valor}")
            portas.add(numero)

    codigos, enganados = interpretar_filtros(protocolo or [])
    if enganados:
        raise ValueError("Isso é um serviço, não um protocolo: use o filtro de serviço")

    enganados, codigos_servico = interpretar_filtros(servico_ or [])
    if enganados:
        raise ValueError("Isso é um protocolo, não um serviço: use o filtro de protocolo")

    if ignorar_porta and not 0 < ignorar_porta < 65536:
        raise ValueError("Porta inválida")

    return {
        "protocolo": codigos,
        "servico": codigos_servico,
        "ip": enderecos,
        "porta": portas,
        "ignorar_porta": ignorar_porta or None,
        "sem_duplicados": bool(sem_duplicados),
    }


def consulta_dns_propria(origem, destino, porta_origem, porta_destino):
    """As consultas que o próprio programa faz para descobrir nomes."""
    local, dns = resolvedor.PORTA_LOCAL, resolvedor.PORTA_DNS
    return ((porta_origem == local and porta_destino == dns and destino in DNS_PROPRIO)
            or (porta_origem == dns and porta_destino == local and origem in DNS_PROPRIO))



def aceita(pacote, filtro):
    """Verifica se o pacote corresponde aos filtros do usuário."""
    origem, destino, protocolo, po, pd = pacote

    if protocolo == UDP and consulta_dns_propria(origem, destino, po, pd):
        return False

    if filtro["protocolo"] and protocolo not in filtro["protocolo"]:
        return False

    if filtro["servico"] and servico(protocolo, po, pd) not in filtro["servico"]:
        return False

    if filtro["ip"] and not (origem in filtro["ip"] or destino in filtro["ip"]):
        return False

    if filtro["porta"] and not (po in filtro["porta"] or pd in filtro["porta"]):
        return False

    return not (filtro["ignorar_porta"] and filtro["ignorar_porta"] in (po, pd))


def filtro_npcap(filtro):
    """Parte do filtro que o Npcap/libpcap consegue aplicar antes do Python."""
    termos = []
    nomes = {TCP: "tcp", UDP: "udp", ARP: "arp", CODIGO["ICMP"]: "icmp", CODIGO["ICMPv6"]: "icmp6",
             CODIGO["IGMP"]: "igmp"}
    # só filtra no kernel se todos os protocolos marcados tiverem nome lá; senão perderia pacotes
    if filtro["protocolo"] and filtro["protocolo"] <= nomes.keys():
        termos.append("(" + " or ".join(nomes[c] for c in sorted(filtro["protocolo"])) + ")")
    if filtro["servico"]:
        opcoes = [f"{'tcp' if p == TCP else 'udp'} port {n}" for c in sorted(filtro["servico"])
                  for p, lista in _SERVICOS[c - 1][1].items() for n in lista]
        termos.append("(" + " or ".join(opcoes) + ")")
    if filtro["ip"]:
        opcoes = ["host " + banco.texto_ip(ip) for ip in sorted(filtro["ip"])]
        termos.append("(" + " or ".join(opcoes) + ")")
    if filtro["porta"]:
        opcoes = [f"port {porta}" for porta in sorted(filtro["porta"])]
        termos.append("(" + " or ".join(opcoes) + ")")
    if filtro["ignorar_porta"]:
        termos.append(f"not port {filtro['ignorar_porta']}")
    return " and ".join(termos)


# ---------------------------------------------------------------- duplicados

JANELA_DUPLICADO_US = 200       # dois quadros idênticos com menos que isto de diferença são suspeitos


class DetectorDuplicados:
    """
    Aponta o mesmo quadro lido duas vezes (por exemplo, a placa e uma interface virtual
    entregando a mesma cópia). Compara os primeiros bytes do quadro (que incluem endereços,
    identificação do IP e números de sequência do TCP) dentro de uma janela de microssegundos.
    Retransmissões de verdade chegam bem depois, então ficam fora da janela.
    """

    def __init__(self, janela_us=JANELA_DUPLICADO_US):
        """Guarda as últimas impressões de quadros dentro da janela de tempo e zera o contador de cópias."""
        self.janela = janela_us
        self.recentes = deque()          # (momento, impressão), do mais antigo ao mais novo
        self.impressoes = {}             # impressão -> momento da última vez
        self.total = 0

    def repetido(self, dados, tamanho, momento):
        """True se este quadro é cópia de outro visto há menos de uma janela."""
        while self.recentes and momento - self.recentes[0][0] > self.janela:
            antigo, impressao = self.recentes.popleft()
            if self.impressoes.get(impressao) == antigo:
                del self.impressoes[impressao]
        impressao = (tamanho, bytes(dados))
        achado = impressao in self.impressoes
        self.impressoes[impressao] = momento
        self.recentes.append((momento, impressao))
        if achado:
            self.total += 1
        return achado


# ---------------------------------------------------------------- leitores

class LeitorLinux:
    """Leitor de pacotes do Linux: lê direto do kernel (AF_PACKET), com horário e contagem de perdas do próprio sistema."""
    def __init__(self, interface):
        """Abre o socket do Linux na interface escolhida, com buffer grande e horário do kernel."""
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, 33, BUFFER_KERNEL)  # SO_RCVBUFFORCE
        except OSError:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BUFFER_KERNEL)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 0, 200000))
        self.sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        self.sock.bind((interface, 3))  # 3 = todos os protocolos
        tipo = Path(f"/sys/class/net/{interface}/type").read_text().strip()
        if tipo == "772":
            try:
                self.sock.setsockopt(263, 23, 1)  # PACKET_IGNORE_OUTGOING: evita cópias
            except OSError:
                pass
        self.enlace = "IP" if tipo == "65534" else "Ether"
        self.loopback = tipo == "772"
        self.buffer = bytearray(LEITURA)
        self.ultimo = 0                 # tamanho do que está no buffer agora
        self.espaco_extras = socket.CMSG_SPACE(struct.calcsize("ll"))
        self.perdidos = 0

    def ler(self):
        """(cabeçalho, tamanho real, enlace, momento em µs) ou None se não chegou nada."""
        try:
            tamanho, extras, _, origem = self.sock.recvmsg_into(
                [self.buffer], self.espaco_extras, socket.MSG_TRUNC)
        except BlockingIOError:
            return None
        if self.loopback and origem[2] == 4:  # no loopback cada pacote aparece duas vezes
            return None
        momento = None
        for nivel, tipo, valor in extras:
            if nivel == socket.SOL_SOCKET and tipo == SO_TIMESTAMPNS:
                segundos, nanos = struct.unpack("ll", valor)
                momento = segundos * 1_000_000 + nanos // 1000
        if momento is None:
            momento = time.time_ns() // 1000
        self.ultimo = min(tamanho, LEITURA)
        return bytes(self.buffer[:min(tamanho, CABECALHO)]), tamanho, self.enlace, momento

    def completo(self):
        """O quadro inteiro (até LEITURA bytes) do último pacote lido. Só para quem precisa do conteúdo."""
        return bytes(self.buffer[:self.ultimo])

    def contar_perdidos(self):
        """Pacotes que o kernel descartou por falta de espaço no buffer (soma desde o início)."""
        _, perdidos = struct.unpack("II", self.sock.getsockopt(263, 6, 8))  # PACKET_STATISTICS
        self.perdidos += perdidos
        return self.perdidos

    def fechar(self):
        """Fecha o socket."""
        self.sock.close()


class LeitorScapy:
    """Leitor de pacotes para Windows/macOS: usa o Scapy (Npcap/libpcap), com filtro aplicado antes do Python."""
    def __init__(self, interface, filtro):
        """Abre a escuta pelo Scapy, aplicando no sistema o que dá do filtro."""
        from scapy.all import conf

        texto = filtro_npcap(filtro)       # roda no kernel e reduz o que chega ao Python
        opcoes = {"filter": texto} if texto else {}
        self.sock = conf.L2listen(iface=interface, promisc=False, **opcoes)
        self.ultimo = b""

    def ler(self):
        """Lê um pacote: (primeiros bytes, tamanho real, tipo de enlace, horário em µs) ou None se nada chegou em 0,2 s."""
        if not self.sock.select([self.sock], 0.2):
            return None
        classe, dados, horario = self.sock.recv_raw()[:3]
        if not dados:
            return None
        # horário informado pelo Npcap/libpcap; o relógio local é só a reserva
        momento = int(horario * 1_000_000) if horario else time.time_ns() // 1000
        self.ultimo = dados
        return dados[:CABECALHO], len(dados), getattr(classe, "__name__", "Ether"), momento

    def completo(self):
        """O quadro inteiro do último pacote lido."""
        return self.ultimo

    def contar_perdidos(self):
        """O Scapy não informa pacotes perdidos: devolve None (o painel mostra n/d)."""
        return None  # não disponível por este caminho

    def fechar(self):
        """Fecha a escuta."""
        self.sock.close()


# ---------------------------------------------------------------- processo de captura

def _executar(config, parar, saida):
    """
    Um único laço lê e processa. Enquanto um lote é gravado, os pacotes esperam
    no buffer do sistema. (Duas threads disputariam o interpretador e leriam menos.)
    """
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # quem coordena a parada é o programa principal
    pai = multiprocessing.parent_process()
    leitor = conn = None
    iniciada = False

    try:
        filtro = config["filtro"]
        if sys.platform.startswith("linux"):
            leitor = LeitorLinux(config["interface"])
        else:
            leitor = LeitorScapy(config["interface"], filtro)
        conn = banco.conectar()
        banco.marcar_inicio_captura(conn)
        iniciada = True
        saida.put({"pronto": True})

        limite = config["limite_mb"] * 1024 * 1024
        escritor = banco.Escritor(conn)
        gravados = volume = 0
        detector = DetectorDuplicados()
        nomes_aprendidos = {}          # {ip: nome} vistos em respostas DNS neste intervalo
        acabou = False

        # Laço principal: a cada INTERVALO (0,5 s) lê pacotes, junta um lote e grava tudo de uma vez.
        # Gravar em lote é muito mais rápido do que gravar pacote por pacote.
        while not acabou:
            registros = []
            agora = time.time()
            fim_do_intervalo = agora + INTERVALO

            while agora < fim_do_intervalo:
                pacote_lido = leitor.ler()
                agora = time.time()
                if pacote_lido is None:
                    if parar.is_set():
                        break
                    continue
                dados, tamanho, enlace, momento = pacote_lido
                pacote = decodificar(dados, enlace)   # só olha os cabeçalhos: endereços, protocolo e portas
                # aprende nomes com as respostas DNS mesmo que o filtro as esconda dos registros
                if pacote[2] == UDP and pacote[3] == dnspassivo.PORTA_DNS:     # resposta DNS passando
                    nomes_aprendidos.update(dnspassivo.aprender(leitor.completo(), enlace))
                if not aceita(pacote, filtro):
                    continue
                if detector.repetido(dados, tamanho, momento) and filtro.get("sem_duplicados"):
                    continue          # só descarta se o usuário pediu; senão apenas conta
                volume += tamanho
                registros.append((momento, *pacote, 1, tamanho))

            acabou = parar.is_set() or (pai is not None and not pai.is_alive())

            # Primeiro os nomes aprendidos (DNS passivo), depois os pacotes do lote.
            if nomes_aprendidos:
                escritor.gravar_nomes(nomes_aprendidos)
                nomes_aprendidos.clear()
            if registros:
                escritor.gravar(registros)
                gravados += sum(r[6] for r in registros)

            # Manda os contadores para o programa principal.
            saida.put({
                "gravados": gravados, "bytes": volume, "perdidos": leitor.contar_perdidos(),
                "duplicados": detector.total,
            })

            if limite and not acabou and banco.tamanho_banco() >= limite:
                saida.put({"aviso": f"Limite de {config['limite_mb']} MB atingido: "
                                    "captura parada. Nada foi apagado."})
                parar.set()

    except PermissionError:
        saida.put({"erro": "Sem permissão para capturar: execute com sudo ou como administrador"})
    except Exception as erro:
        saida.put({"erro": str(erro)})
    finally:
        if leitor is not None:
            leitor.fechar()
        if conn is not None:
            if iniciada:
                banco.marcar_fim_captura(conn)
            conn.close()


# ---------------------------------------------------------------- controle (processo principal)

_contexto = multiprocessing.get_context("spawn")
_lock = Lock()
_parar = None
_consumidor = None


def _estado_inicial():
    """Estado zerado da captura: ainda não pronta, sem pacotes, sem erro."""
    return {"pronto": False, "gravados": 0, "bytes": 0,
            "perdidos": None, "duplicados": 0, "erro": None, "aviso": None}


_estado = _estado_inicial()


def _consumir(processo, saida):
    """Thread do programa principal: recebe as mensagens do processo de captura e guarda o estado."""
    while True:
        try:
            mensagem = saida.get(timeout=0.2)
        except Empty:
            if not processo.is_alive():
                break
            continue
        with _lock:
            _estado.update({k: v for k, v in mensagem.items() if v is not None})

    processo.join()
    with _lock:
        if processo.exitcode and not _estado["erro"]:
            _estado["erro"] = "O processo de captura encerrou inesperadamente"


def _ativa():
    """True se existe uma captura em andamento."""
    return _consumidor is not None and _consumidor.is_alive()


def iniciar_captura(interface, filtro=None, limite_mb=500):
    """Abre o processo de captura. Devolve False se já havia uma captura rodando."""
    global _parar, _consumidor, _estado

    with _lock:
        if _ativa():
            return False

        config = {"interface": interface, "limite_mb": limite_mb,
                  "filtro": filtro or preparar_filtro()}
        _estado = _estado_inicial()
        _parar = _contexto.Event()
        saida = _contexto.Queue()
        processo = _contexto.Process(target=_executar, args=(config, _parar, saida), daemon=True)
        processo.start()
        _consumidor = Thread(target=_consumir, args=(processo, saida), daemon=True)
        _consumidor.start()
        return True


def parar_captura():
    """Pede que a captura pare. False se não havia captura."""
    with _lock:
        if not _ativa():
            return False
        _parar.set()
        return True


def status_captura():
    """Situação atual da captura (rodando, parando, contadores, perdas, duplicados, erro)."""
    with _lock:
        ativa = _ativa()
        return {
            "capturando": ativa,
            "parando": ativa and _parar.is_set(),
            "pacotes_capturados": _estado["gravados"],
            **_estado,
        }
