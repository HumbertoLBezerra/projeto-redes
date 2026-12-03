
import sqlite3
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from banco import conectar, exportar_log
from models import Pacote, Estatisticas
from scapy.all import conf
from captura import (
    iniciar_captura,
    parar_captura,
    status_captura
)


app = FastAPI(
    title="TrafficGuard API",
    description="API de monitoramento de tráfego de rede",
    version="1.0.0"
)


PAGINA = Path(__file__).parent / "static" / "index.html"


@app.get("/")
def inicio():
    return FileResponse(PAGINA)


@app.get("/export")
def exportar(origem: str | None = None, protocolo: str | None = None):
    conn = conectar()

    try:
        arquivo = exportar_log(conn, "logs/captura.log", origem, protocolo)
    finally:
        conn.close()

    return FileResponse(arquivo, filename="captura.log", media_type="text/plain")


@app.get("/health")
def health():
    return {"status": "online"}




@app.get("/packets", response_model=list[Pacote])
def listar_pacotes(
    origem: str | None = None,
    destino: str | None = None,
    protocolo: str | None = None,
    limite: int = 100,
    pagina: int = 1
):
    conn = conectar()

    try:
        conn.row_factory = sqlite3.Row

        limite = max(1, min(limite, 1000))
        pagina = max(1, pagina)

        offset = (pagina - 1) * limite

        sql = "SELECT * FROM pacotes WHERE 1=1"
        params = []

        if origem:
            sql += " AND origem = ?"
            params.append(origem)

        if destino:
            sql += " AND destino = ?"
            params.append(destino)

        if protocolo:
            sql += " AND protocolo = ?"
            params.append(protocolo)

        sql += " ORDER BY id DESC LIMIT ? OFFSET ?"

        params.extend([limite, offset])

        cursor = conn.execute(sql, params)

        return [dict(pacote) for pacote in cursor.fetchall()]

    finally:
        conn.close()



@app.get("/statistics", response_model=Estatisticas)
def estatisticas():
    conn = conectar()

    try:
        conn.row_factory = sqlite3.Row

        total = conn.execute(
            "SELECT COUNT(*) FROM pacotes"
        ).fetchone()[0]

        volume = conn.execute(
            "SELECT COALESCE(SUM(tamanho), 0) FROM pacotes"
        ).fetchone()[0]

        protocolos = conn.execute("""
            SELECT protocolo, COUNT(*) AS quantidade
            FROM pacotes
            GROUP BY protocolo
            ORDER BY quantidade DESC
        """).fetchall()

        origens = conn.execute("""
            SELECT origem, COUNT(*) AS quantidade
            FROM pacotes
            WHERE origem IS NOT NULL
            GROUP BY origem
            ORDER BY quantidade DESC
            LIMIT 5
        """).fetchall()

        destinos = conn.execute("""
            SELECT destino, COUNT(*) AS quantidade
            FROM pacotes
            WHERE destino IS NOT NULL
            GROUP BY destino
            ORDER BY quantidade DESC
            LIMIT 5
        """).fetchall()

        return {
            "total_pacotes": total,
            "volume_bytes": volume,
            "protocolos": [dict(p) for p in protocolos],
            "principais_origens": [dict(o) for o in origens],
            "principais_destinos": [dict(d) for d in destinos]
        }

    finally:
        conn.close()



@app.get("/packets/{id}", response_model=Pacote)
def buscar_pacote(id: int):
    conn = conectar()

    try:
        conn.row_factory = sqlite3.Row

        pacote = conn.execute(
            "SELECT * FROM pacotes WHERE id = ?",
            (id,)
        ).fetchone()

        if pacote is None:
            raise HTTPException(
                status_code=404,
                detail="Pacote não encontrado"
            )

        return dict(pacote)

    finally:
        conn.close()



@app.get("/interfaces")
def listar_interfaces():
    interfaces = []

    for interface in conf.ifaces.values():
        interfaces.append({
            "nome": interface.name,
            "descricao": interface.description,
            "identificador": interface.network_name,
            "ip": interface.ip,
            "mac": interface.mac
        })

    return {
        "total": len(interfaces),
        "interfaces": interfaces
    }



@app.post("/capture/start")
def iniciar(interface: str):

    interfaces = [
        i.network_name
        for i in conf.ifaces.values()
    ]

    if interface not in interfaces:
        raise HTTPException(
            status_code=400,
            detail="Interface inválida"
        )

    if not iniciar_captura(interface):
        raise HTTPException(
            status_code=409,
            detail="Já existe uma captura em andamento"
        )

    return {
        "mensagem": "Início da captura solicitado",
        "interface": interface
    }


@app.post("/capture/stop")
def parar():

    if not parar_captura():
        raise HTTPException(
            status_code=409,
            detail="Nenhuma captura em andamento"
        )

    return {
        "mensagem": "Interrupção solicitada"
    }


@app.get("/capture/status")
def consultar_status():
    return status_captura()
