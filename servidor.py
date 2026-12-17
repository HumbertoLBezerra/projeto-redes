"""
Servidor web (FastAPI): entrega as páginas de static/ e a API que elas usam.

Como se liga ao resto: o main.py sobe este servidor; as rotas chamam banco.py (dados),
captura.py (iniciar/parar a captura), resolvedor.py (DNS), comandos.py (terminal).
Nenhuma regra de captura mora aqui: as funções daqui só validam o pedido, chamam quem sabe
fazer e devolvem a resposta.

Segurança básica: só aceita endereços permitidos, exige senha fora do localhost,
confere a origem dos pedidos que alteram algo e só liga o terminal de comandos onde permitido.
"""
import base64
import secrets
from datetime import datetime
from threading import Timer
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from scapy.all import conf

import banco
import exportacao
import comandos
import recursos
import resolvedor
from protocolos import PROTOCOLOS, SERVICOS
from captura import iniciar_captura, parar_captura, preparar_filtro, status_captura
from models import Estatisticas, Pacote

ESTATICOS = recursos.PASTA_RECURSOS / "static"

app = FastAPI(
    title="Wyrmwatch API",
    description="API de monitoramento de tráfego de rede",
    version="3.0.0"
)

# ---------------------------------------------------------------- acesso

ENDERECOS_LOCAIS = {"127.0.0.1", "localhost"}
_acesso = {"hosts": ENDERECOS_LOCAIS, "senha": None, "terminal": True}  # padrão: só esta máquina


def configurar_acesso(ip, senha=None, terminal=None):
    """
    Chamado pelo main.py com o IP escolhido. Fora do localhost exige senha.
    `terminal` liga/desliga a execução de comandos pela página: se não for dito, fica ligada só
    no localhost (quem abre a página por outra máquina da rede precisa que isso seja pedido).
    """
    _acesso["terminal"] = (ip == "127.0.0.1") if terminal is None else bool(terminal)
    if ip != "127.0.0.1" and not senha:
        raise ValueError("É obrigatório definir uma senha fora do localhost")
    _acesso["hosts"] = None if ip == "0.0.0.0" else ENDERECOS_LOCAIS | {ip}
    _acesso["senha"] = senha


_encerramento = {"funcao": None}


def definir_encerramento(funcao):
    """Chamado pelo main.py: diz o que fazer para desligar o servidor web."""
    _encerramento["funcao"] = funcao


def senha_correta(cabecalho):
    """Confere a senha do cabeçalho Authorization (Basic) sem vazar informação pelo tempo de resposta."""
    tipo, _, valor = cabecalho.partition(" ")
    if tipo.lower() != "basic":
        return False
    try:
        senha = base64.b64decode(valor).decode("utf-8").partition(":")[2]
    except ValueError:
        return False
    return secrets.compare_digest(senha.encode(), _acesso["senha"].encode())


@app.middleware("http")
async def proteger(request: Request, call_next):
    """Filtro de todas as requisições: confere o endereço, a senha e a origem das chamadas que alteram algo."""
    host = request.headers.get("host", "").split(":")[0]
    if _acesso["hosts"] is not None and host not in _acesso["hosts"]:
        return JSONResponse({"detail": "Endereço não permitido"}, status_code=400)

    if _acesso["senha"] and not senha_correta(request.headers.get("authorization", "")):
        return JSONResponse({"detail": "Senha necessária"}, status_code=401,
                            headers={"WWW-Authenticate": 'Basic realm="Wyrmwatch", charset="UTF-8"'})

    # impede que outro site aberto no navegador comande a captura ou apague dados
    origem = request.headers.get("origin")
    if request.method not in ("GET", "HEAD") and origem:
        if urlparse(origem).netloc != request.headers.get("host"):
            return JSONResponse({"detail": "Origem não permitida"}, status_code=403)

    return await call_next(request)


# ---------------------------------------------------------------- páginas

def pagina(nome):
    """Entrega um arquivo HTML da pasta static."""
    return FileResponse(ESTATICOS / nome)


@app.get("/")
def inicio():
    """Página inicial."""
    return pagina("index.html")


@app.get("/painel")
def painel():
    """Página do painel (controle da captura)."""
    return pagina("painel.html")


@app.get("/terminal")
def terminal():
    """Página do terminal de comandos."""
    return pagina("terminal.html")


@app.get("/terminal/estado")
def estado_terminal():
    """Diz à página se os comandos estão liberados e em que sistema o servidor roda."""
    return {"habilitado": _acesso["terminal"], **comandos.sistema()}


def exigir_terminal():
    """Recusa a chamada (403) se a execução de comandos estiver desligada."""
    if not _acesso["terminal"]:
        raise HTTPException(status_code=403, detail="Comandos desativados neste servidor "
                            "(para liberar, inicie o programa com --terminal-remoto ou sem --sem-terminal)")


@app.post("/terminal/executar")
def executar_comando(comando: str, pasta: str | None = None, tempo: int = comandos.TEMPO_PADRAO):
    """Começa a rodar um comando do sistema. A saída é lida depois em /terminal/saida."""
    exigir_terminal()
    if len(comando) > 8000:
        raise HTTPException(status_code=400, detail="Comando muito longo")
    return comandos.iniciar(comando, pasta, tempo)


@app.get("/terminal/saida")
def saida_comando(id: int, desde: int = 0):
    """O que o comando escreveu desde a posição `desde` (a página repete isso a cada instante)."""
    exigir_terminal()
    r = comandos.saida(id, max(0, desde))
    if r is None:
        raise HTTPException(status_code=404, detail="Comando não encontrado")
    return r


@app.post("/terminal/cancelar")
def cancelar_comando(id: int):
    """Encerra um comando em andamento."""
    exigir_terminal()
    if not comandos.cancelar(id):
        raise HTTPException(status_code=404, detail="Comando não encontrado")
    return {"mensagem": "Cancelado"}


@app.get("/arquivos")
def arquivos():
    """Página de logs e dados."""
    return pagina("arquivos.html")


@app.get("/estilo.css")
def estilo():
    """Folha de estilo comum a todas as páginas."""
    return pagina("estilo.css")


@app.get("/comum.js")
def comum():
    """JavaScript comum a todas as páginas."""
    return pagina("comum.js")


@app.get("/sobre")
def sobre():
    """Página Sobre."""
    return pagina("sobre.html")


@app.get("/ajuda")
def ajuda():
    """Página Ajuda e Wiki."""
    return pagina("ajuda.html")


@app.get("/contatos.json")
def contatos():
    """Um contatos.json ao lado do programa tem prioridade sobre o que vem embutido."""
    externo = recursos.PASTA_DADOS / "contatos.json"
    return FileResponse(externo if externo.is_file() else ESTATICOS / "contatos.json")


@app.get("/img/{nome}")
def imagem(nome: str):
    """Entrega uma imagem da pasta static/img."""
    for arquivo in (ESTATICOS / "img").iterdir():     # só entrega o que existe na pasta
        if arquivo.name == nome:
            return FileResponse(arquivo)
    raise HTTPException(status_code=404, detail="Imagem não encontrada")


@app.get("/health")
def health():
    """Resposta simples para saber se o servidor está de pé."""
    return {"status": "online"}


# ---------------------------------------------------------------- dados

@app.get("/packets", response_model=list[Pacote])
def listar_pacotes(
    origem: str | None = None,
    destino: str | None = None,
    protocolo: str | None = None,
    servico: str | None = None,
    busca: str | None = None,
    limite: int = 100,
    pagina: int = 1
):
    """Lista registros. `protocolo` (TCP, ARP...) e `servico` (HTTPS, DNS...) são filtros separados."""
    conn = banco.conectar()
    try:
        return banco.listar(conn, origem, destino, protocolo,
                            max(1, min(limite, 1000)), max(1, pagina), servico, busca)
    except ValueError as erro:
        raise HTTPException(status_code=400, detail=str(erro))
    finally:
        conn.close()


@app.get("/packets-contagem")
def contar_pacotes(
    origem: str | None = None,
    destino: str | None = None,
    protocolo: str | None = None,
    servico: str | None = None,
    busca: str | None = None
):
    """Total de registros e tamanho estimado do log para os filtros dados (para avisar antes de baixar)."""
    conn = banco.conectar()
    try:
        r = banco.contar(conn, origem, destino, protocolo, servico, busca)
    except ValueError as erro:
        raise HTTPException(status_code=400, detail=str(erro))
    finally:
        conn.close()
    return {**r, "limite_aviso": banco.AVISO_LOG_BYTES, "grande": r["bytes_estimados"] >= banco.AVISO_LOG_BYTES}


@app.get("/packets/{id}", response_model=Pacote)
def buscar_pacote(id: int):
    """Um registro pelo id."""
    conn = banco.conectar()
    try:
        pacote = banco.buscar(conn, id)
    finally:
        conn.close()

    if pacote is None:
        raise HTTPException(status_code=404, detail="Pacote não encontrado")
    return pacote


@app.delete("/packets")
def apagar_pacotes():
    """Apaga todos os dados (só com a captura parada)."""
    if status_captura()["capturando"]:
        raise HTTPException(status_code=409, detail="Pare a captura antes de apagar os dados")

    conn = banco.conectar()
    try:
        return {"apagados": banco.apagar_dados(conn)}
    finally:
        conn.close()


@app.get("/statistics", response_model=Estatisticas)
def estatisticas():
    """Totais do banco e da captura atual."""
    conn = banco.conectar()
    try:
        return banco.estatisticas(conn)
    finally:
        conn.close()


# ---------------------------------------------------------------- captura

@app.get("/interfaces")
def listar_interfaces():
    """Placas de rede disponíveis (nome, IP e descrição)."""
    interfaces = [
        {
            "nome": i.name,
            "descricao": i.description,
            "identificador": i.network_name,
            "ip": i.ip,
            "mac": i.mac
        }
        for i in conf.ifaces.values()
    ]
    return {"total": len(interfaces), "interfaces": interfaces}


@app.post("/capture/start")
def iniciar(
    interface: str,
    protocolo: str | None = None,
    servico: str | None = None,
    ip: str | None = None,
    porta: str | None = None,
    ignorar_porta: int | None = 8000,
    limite_mb: int = 500,
    sem_duplicados: bool = False
):
    """Inicia a captura com a interface e os filtros escolhidos."""
    if interface not in [i.network_name for i in conf.ifaces.values()]:
        raise HTTPException(status_code=400, detail="Interface inválida")

    try:
        filtro = preparar_filtro(protocolo, ip, porta, ignorar_porta, servico, sem_duplicados)
    except ValueError as erro:
        raise HTTPException(status_code=400, detail=str(erro))

    if not iniciar_captura(interface, filtro, max(0, limite_mb)):
        raise HTTPException(status_code=409, detail="Já existe uma captura em andamento")

    return {"mensagem": "Início da captura solicitado", "interface": interface}


@app.post("/capture/stop")
def parar():
    """Pede a parada da captura."""
    if not parar_captura():
        raise HTTPException(status_code=409, detail="Nenhuma captura em andamento")
    return {"mensagem": "Interrupção solicitada"}


@app.post("/encerrar")
def encerrar():
    """Para a captura e desliga o programa inteiro (o botão Encerrar do menu)."""
    if _encerramento["funcao"] is None:
        raise HTTPException(status_code=503, detail="Encerramento indisponível")
    parar_captura()
    Timer(0.4, _encerramento["funcao"]).start()  # dá tempo de a resposta chegar ao navegador
    return {"mensagem": "Encerrando o Wyrmwatch"}


@app.get("/capture/status")
def consultar_status():
    """Estado da captura e tamanho do banco."""
    return {**status_captura(), "banco_bytes": banco.tamanho_banco()}


# ---------------------------------------------------------------- protocolos e nomes

@app.get("/protocolos/usados")
def protocolos_usados():
    """Protocolos e serviços que já apareceram no banco, com a quantidade de cada."""
    conn = banco.conectar()
    try:
        return banco.protocolos_usados(conn)
    finally:
        conn.close()


@app.get("/protocolos")
def listar_protocolos():
    """Lista completa de protocolos e serviços que o programa reconhece."""
    return {"protocolos": PROTOCOLOS, "servicos": SERVICOS[1:]}


@app.get("/dns")
def situacao_dns():
    """Situação do trabalho de DNS (servidor, nomes, pendentes)."""
    conn = banco.conectar()
    try:
        return resolvedor.atualizador.situacao(conn)
    finally:
        conn.close()


@app.post("/dns")
def escolher_dns(servidor: str):
    """Escolhe o servidor DNS das consultas reversas (cloudflare, google ou desligado)."""
    if servidor not in (*resolvedor.SERVIDORES, "desligado"):
        raise HTTPException(status_code=400, detail="Servidor DNS inválido")
    conn = banco.conectar()
    try:
        banco.gravar_config(conn, "dns", servidor)
    finally:
        conn.close()
    return {"servidor": servidor}


# ---------------------------------------------------------------- logs

def caminho_log(nome):
    """Acha um log pelo nome dentro da pasta de logs (evita caminhos fora dela)."""
    for arquivo in banco.arquivos_de_log():
        if arquivo.name == nome:
            return arquivo
    raise HTTPException(status_code=404, detail="Log não encontrado")


@app.get("/export")
def exportar(
    origem: str | None = None,
    protocolo: str | None = None,
    destino: str | None = None,
    nomes: bool = False,
    servico: str | None = None,
    busca: str | None = None,
    formato: str = "html"
):
    """Gera um log com os filtros dados e devolve o arquivo para baixar (HTML por padrão; formato=log pede texto)."""
    if formato not in ("html", "log"):
        raise HTTPException(status_code=400, detail="Formato inválido: use html ou log")
    conn = banco.conectar()
    try:
        if formato == "html" and banco.contar(conn, origem, destino, protocolo, servico, busca)["total"] > exportacao.LIMITE_REGISTROS:
            formato = "log"                   # registros demais para uma página HTML
        nome = f"captura_{datetime.now():%Y%m%d_%H%M%S_%f}.{formato}"
        gerar = exportacao.exportar_html if formato == "html" else banco.exportar_log
        arquivo = gerar(conn, banco.PASTA_LOGS / nome, origem, protocolo, destino, nomes, servico, busca)
    except ValueError as erro:
        raise HTTPException(status_code=400, detail=str(erro))
    finally:
        conn.close()
    tipo = "text/html; charset=utf-8" if formato == "html" else "text/plain; charset=utf-8"
    return FileResponse(arquivo, filename=nome, media_type=tipo)


@app.get("/logs")
def listar_logs():
    """Logs já gerados e o tamanho de cada um."""
    return [{"nome": a.name, "bytes": a.stat().st_size}
            for a in sorted(banco.arquivos_de_log(), key=lambda a: a.name, reverse=True)]


@app.get("/logs/{nome}")
def baixar_log(nome: str):
    """Baixa um log salvo."""
    return FileResponse(caminho_log(nome), filename=nome)


@app.delete("/logs/{nome}")
def apagar_log(nome: str):
    """Apaga um log salvo."""
    caminho_log(nome).unlink()
    return {"apagado": nome}
