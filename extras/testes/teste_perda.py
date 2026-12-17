"""
Descobre a partir de quantos pacotes por segundo esta máquina começa a perder.
Linux:  sudo .venv/bin/python extras/testes/teste_perda.py [segundos] [taxas...]
Gera tráfego UDP só no loopback e usa um banco separado (o seu não é alterado).
"""
import socket
import subprocess
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]      # este arquivo fica em extras/testes/; o aplicativo está duas pastas acima
sys.path.insert(0, str(RAIZ))

import banco  # noqa: E402
import captura  # noqa: E402

# vale também para o processo de captura, que reimporta este arquivo
banco.ARQUIVO_DB = Path(__file__).resolve().parent / "teste_perda.db"
PORTA = 9999


def enviar(taxa, segundos):
    """Roda em outro processo: envia pacotes UDP no loopback numa taxa fixa (pacotes por segundo) e imprime quantos enviou."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    total, inicio = 0, time.time()
    while (passado := time.time() - inicio) < segundos:
        if total >= passado * taxa:
            time.sleep(0.0005)
            continue
        for _ in range(50):
            s.sendto(b"x" * 100, ("127.0.0.1", PORTA))
        total += 50
    print(total, time.time() - inicio)


def apagar_banco_de_teste():
    """Apaga o banco de teste (arquivo, -wal e -shm) para cada medição começar do zero."""
    for sufixo in ("", "-wal", "-shm"):
        Path(f"{banco.ARQUIVO_DB}{sufixo}").unlink(missing_ok=True)


def medir(taxa, segundos):
    """Mede uma taxa: captura, envia, espera esvaziar e imprime enviados x gravados (perda = enviados - gravados)."""
    apagar_banco_de_teste()
    captura.iniciar_captura("lo", captura.preparar_filtro("UDP", porta=PORTA), 0)
    while not captura.status_captura()["pronto"]:
        if not captura.status_captura()["capturando"]:
            sys.exit(captura.status_captura()["erro"])
        time.sleep(0.05)

    saida = subprocess.check_output([sys.executable, __file__, "enviar", str(taxa), str(segundos)])
    enviados, duracao = int(saida.split()[0]), float(saida.split()[1])

    anterior = -1
    while captura.status_captura()["pacotes_capturados"] != anterior:  # espera esvaziar o buffer
        anterior = captura.status_captura()["pacotes_capturados"]
        time.sleep(2)

    captura.parar_captura()
    while captura.status_captura()["capturando"]:
        time.sleep(0.1)

    s = captura.status_captura()
    gravados = s["pacotes_capturados"]
    print(f"{enviados / duracao:>9.0f} pacotes/s por {segundos}s: enviados {enviados}, "
          f"gravados {gravados} ({100 * gravados / enviados:.2f}%), perdidos {enviados - gravados}, "
          f"banco {banco.tamanho_banco() / 1e6:.0f} MB", flush=True)


def main():
    """Roda as taxas pedidas (ou as padrão) e mostra a tabela de perda."""
    if not sys.platform.startswith("linux"):
        sys.exit("Este teste funciona apenas no Linux.")
    segundos = int(sys.argv[1]) if len(sys.argv) > 1 else 20
    taxas = [int(t) for t in sys.argv[2:]] or [20000, 50000, 80000, 100000, 120000, 150000, 200000]
    destino = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    destino.bind(("127.0.0.1", PORTA))
    try:
        for taxa in taxas:
            medir(taxa, segundos)
    finally:
        captura.parar_captura()
        apagar_banco_de_teste()


if __name__ == "__main__":
    if sys.argv[1:2] == ["enviar"]:
        enviar(int(sys.argv[2]), float(sys.argv[3]))
    else:
        main()
