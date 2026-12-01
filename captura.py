
from threading import Thread, Event, Lock
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP
from banco import conectar, gravar_lote

_thread = None
_parar = Event()
_lock = Lock()
_total = 0
_erro = None


def processar_pacote(pacote):
    origem = None
    destino = None
    protocolo = "OUTRO"

    if IP in pacote:
        origem = pacote[IP].src
        destino = pacote[IP].dst

    elif IPv6 in pacote:
        origem = pacote[IPv6].src
        destino = pacote[IPv6].dst

    if TCP in pacote:
        protocolo = "TCP"
    elif UDP in pacote:
        protocolo = "UDP"
    elif ICMP in pacote:
        protocolo = "ICMP"

    return {
        "momento": float(pacote.time),
        "origem": origem,
        "destino": destino,
        "protocolo": protocolo,
        "tamanho": len(pacote),
        "resumo": pacote.summary()
    }


def executar_captura(interface):
    global _total, _erro

    conn = None

    try:
        conn = conectar()

        while not _parar.is_set():
            pacotes = sniff(
                iface=interface,
                timeout=1,
                promisc=False
            )

            registros = [
                processar_pacote(p)
                for p in pacotes
            ]

            if registros:
                gravar_lote(conn, registros)

                with _lock:
                    _total += len(registros)

    except Exception as erro:
        with _lock:
            _erro = str(erro)

    finally:
        if conn is not None:
            conn.close()


def iniciar_captura(interface):
    global _thread, _total, _erro

    with _lock:
        if _thread is not None and _thread.is_alive():
            return False

        _parar.clear()
        _total = 0
        _erro = None

        _thread = Thread(
            target=executar_captura,
            args=(interface,),
            daemon=True
        )

        _thread.start()
        return True


def parar_captura():
    with _lock:
        if _thread is None or not _thread.is_alive():
            return False

        _parar.set()
        return True


def status_captura():
    with _lock:
        ativa = (
            _thread is not None
            and _thread.is_alive()
        )

        return {
            "capturando": ativa,
            "parando": ativa and _parar.is_set(),
            "pacotes_capturados": _total,
            "erro": _erro
        }
