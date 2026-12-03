import time
import webbrowser
from threading import Timer

import uvicorn

from captura import parar_captura, status_captura
from servidor import app

ENDERECO = "http://127.0.0.1:8000"


def main():
    print(f"TrafficGuard em {ENDERECO} (Ctrl+C para sair)")
    Timer(1.5, webbrowser.open, args=(ENDERECO,)).start()

    try:
        uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")
    finally:
        parar_captura()
        while status_captura()["capturando"]:
            time.sleep(0.2)


if __name__ == "__main__":
    main()
