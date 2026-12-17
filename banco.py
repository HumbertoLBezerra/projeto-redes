import socket
import sqlite3
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

import recursos
from protocolos import COM_PORTAS, PROTOCOLOS, SERVICOS, interpretar_filtros, servico

PASTA = recursos.PASTA_DADOS
ARQUIVO_DB = PASTA / "trafego.db"
PASTA_LOGS = PASTA / "logs"

INATIVIDADE_US = 10_000_000
DURACAO_MAXIMA_US = 60_000_000
MAX_ABERTOS = 50_000
LIMPEZA_US = 5_000_000

ESQUEMA = """
CREATE TABLE IF NOT EXISTS enderecos (id INTEGER PRIMARY KEY, ip TEXT NOT NULL UNIQUE,
    nome TEXT, nome_completo TEXT, verificado INTEGER, fonte INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS registros (
    id INTEGER PRIMARY KEY,
    inicio INTEGER NOT NULL,
    fim INTEGER NOT NULL,
    origem INTEGER NOT NULL,
    destino INTEGER NOT NULL,
    protocolo INTEGER NOT NULL,
    porta_origem INTEGER NOT NULL,
    porta_destino INTEGER NOT NULL,
    pacotes INTEGER NOT NULL,
    bytes INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_origem ON registros(origem);
CREATE INDEX IF NOT EXISTS idx_destino ON registros(destino);
CREATE TABLE IF NOT EXISTS totais_protocolo (chave INTEGER PRIMARY KEY, pacotes INTEGER NOT NULL, bytes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS totais_servico (chave INTEGER PRIMARY KEY, pacotes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS totais_origem (chave INTEGER PRIMARY KEY, pacotes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS totais_destino (chave INTEGER PRIMARY KEY, pacotes INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS base_protocolo (chave INTEGER PRIMARY KEY, pacotes INTEGER NOT NULL, bytes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS base_servico (chave INTEGER PRIMARY KEY, pacotes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS base_origem (chave INTEGER PRIMARY KEY, pacotes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS base_destino (chave INTEGER PRIMARY KEY, pacotes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS marcas (nome TEXT PRIMARY KEY, momento INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS config (nome TEXT PRIMARY KEY, valor TEXT NOT NULL);
"""
GRUPOS = ("protocolo", "servico", "origem", "destino")


def conectar(avisar=None):
    conn = sqlite3.connect(ARQUIVO_DB, check_same_thread=False, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.create_function("servico", 3, servico, deterministic=True)
    conn.create_function("contem", 8, _contem, deterministic=True)
    conn.executescript(ESQUEMA)
    return conn


def texto_ip(endereco):
    if len(endereco) == 6:
        return endereco.hex(":")
    familia = socket.AF_INET if len(endereco) == 4 else socket.AF_INET6
    return socket.inet_ntop(familia, endereco)


class Grupo:
    __slots__ = ("id", "inicio", "fim", "pacotes", "bytes", "o", "d", "s", "protocolo",
                 "gravado", "sujo", "novos_pacotes", "novos_bytes")

    def __init__(self, id_, momento, o, d, s, protocolo):
        self.id, self.inicio, self.fim = id_, momento, momento
        self.pacotes = self.bytes = 0
        self.o, self.d, self.s, self.protocolo = o, d, s, protocolo
        self.gravado = False
        self.sujo = False
        self.novos_pacotes = self.novos_bytes = 0


class Escritor:

    def __init__(self, conn):
        self.conn = conn
        self.ids = {}
        self.abertos = {}
        self.ultima_limpeza = 0
        self._sincronizar()

    def _sincronizar(self):
        self.proximo_id = self.conn.execute("SELECT COALESCE(MAX(id), 0) + 1 FROM registros").fetchone()[0]

    def _id(self, endereco):
        if endereco is None:
            return 0
        numero = self.ids.get(endereco)
        if numero is None:
            ip = texto_ip(endereco)
            self.conn.execute("INSERT OR IGNORE INTO enderecos (ip) VALUES (?)", (ip,))
            numero = self.conn.execute("SELECT id FROM enderecos WHERE ip = ?", (ip,)).fetchone()[0]
            self.ids[endereco] = numero
        return numero

    def gravar_nomes(self, nomes):
        from resolvedor import dominio, classificar
        agora = time.time_ns() // 1000
        with self.conn:
            for ip, completo in nomes.items():
                if classificar(ip) in ("multicast", "esta máquina", "sem endereço"):
                    continue
                self.conn.execute("INSERT OR IGNORE INTO enderecos (ip) VALUES (?)", (ip,))
                self.conn.execute(
                    "UPDATE enderecos SET nome = ?, nome_completo = ?, verificado = ?, fonte = 1 WHERE ip = ?",
                    (dominio(completo), completo, agora, ip))

    def gravar(self, registros):
        if not registros:
            return
        try:
            with self.conn:
                self._gravar(registros)
        except BaseException:
            self.abertos.clear()
            self.ids.clear()
            self._sincronizar()
            raise

    def _gravar(self, registros):
        por_protocolo, volume, por_servico = Counter(), Counter(), Counter()
        por_origem, por_destino = Counter(), Counter()
        novas, atualizadas, sujos, ultimo = [], [], [], 0

        for momento, origem, destino, protocolo, po, pd, pacotes, tamanho in registros:
            if momento > ultimo:
                ultimo = momento
            chave = (origem, destino, protocolo, po, pd)
            g = self.abertos.get(chave)
            if g is None or momento - g.fim > INATIVIDADE_US or momento - g.inicio >= DURACAO_MAXIMA_US:
                g = Grupo(self.proximo_id, momento, self._id(origem), self._id(destino),
                          servico(protocolo, po, pd), protocolo)
                self.proximo_id += 1
                self.abertos[chave] = g
            if momento > g.fim:
                g.fim = momento
            elif momento < g.inicio:
                g.inicio = momento
            g.pacotes += pacotes
            g.bytes += tamanho
            g.novos_pacotes += pacotes
            g.novos_bytes += tamanho
            if not g.sujo:
                g.sujo = True
                sujos.append((g, chave))

        for g, chave in sujos:
            if g.gravado:
                atualizadas.append((g.inicio, g.fim, g.pacotes, g.bytes, g.id))
            else:
                novas.append((g.id, g.inicio, g.fim, g.o, g.d, g.protocolo, chave[3] or 0, chave[4] or 0, g.pacotes, g.bytes))
                g.gravado = True
            g.sujo = False
            por_protocolo[g.protocolo] += g.novos_pacotes
            volume[g.protocolo] += g.novos_bytes
            if g.s:
                por_servico[g.s] += g.novos_pacotes
            if g.o:
                por_origem[g.o] += g.novos_pacotes
            if g.d:
                por_destino[g.d] += g.novos_pacotes
            g.novos_pacotes = g.novos_bytes = 0

        self.conn.executemany("INSERT INTO registros VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", novas)
        self.conn.executemany("UPDATE registros SET inicio = ?, fim = ?, pacotes = ?, bytes = ? WHERE id = ?", atualizadas)
        self.conn.executemany(
            "INSERT INTO totais_protocolo VALUES (?, ?, ?) ON CONFLICT(chave) DO UPDATE SET "
            "pacotes = pacotes + excluded.pacotes, bytes = bytes + excluded.bytes",
            [(k, v, volume[k]) for k, v in por_protocolo.items()])
        for nome, contagem in (("servico", por_servico), ("origem", por_origem), ("destino", por_destino)):
            _somar(self.conn, nome, contagem)
        self._limpar(ultimo)

    def _limpar(self, agora):
        if agora - self.ultima_limpeza < LIMPEZA_US and len(self.abertos) <= MAX_ABERTOS:
            return
        self.ultima_limpeza = agora
        for chave in [c for c, g in self.abertos.items() if agora - g.fim > INATIVIDADE_US]:
            del self.abertos[chave]
        if len(self.abertos) > MAX_ABERTOS:
            antigas = sorted(self.abertos, key=lambda c: self.abertos[c].fim)
            for chave in antigas[:len(antigas) // 2]:
                del self.abertos[chave]


def _somar(conn, nome, contagem):
    conn.executemany(
        f"INSERT INTO totais_{nome} VALUES (?, ?) ON CONFLICT(chave) DO UPDATE SET "
        "pacotes = pacotes + excluded.pacotes", list(contagem.items()))


def nomes_enderecos(conn, ids=None):
    if ids is None:
        return {i: (ip, nome) for i, ip, nome in conn.execute("SELECT id, ip, nome FROM enderecos")}
    resultado, ids = {}, list(ids)
    for i in range(0, len(ids), 500):
        parte = ids[i:i + 500]
        marcas = ",".join("?" * len(parte))
        for numero, ip, nome in conn.execute(f"SELECT id, ip, nome FROM enderecos WHERE id IN ({marcas})", parte):
            resultado[numero] = (ip, nome)
    return resultado


def _filtros_separados(protocolo, servico_):
    protocolos_pedidos, enganados = interpretar_filtros(protocolo or [])
    if enganados:
        raise ValueError("Isso é um serviço, não um protocolo: use o filtro de serviço")
    enganados, servicos_pedidos = interpretar_filtros(servico_ or [])
    if enganados:
        raise ValueError("Isso é um protocolo, não um serviço: use o filtro de protocolo")
    return protocolos_pedidos, servicos_pedidos


def _contem(busca, ip_o, nome_o, ip_d, nome_d, protocolo, po, pd):
    palheiro = " ".join(str(x) for x in (
        ip_o or "", nome_o or "", ip_d or "", nome_d or "", PROTOCOLOS[protocolo],
        SERVICOS[servico(protocolo, po, pd)], po or "", pd or "")).lower()
    return busca in palheiro


def _preparar_consulta(conn, origem, destino, protocolo, servico_=None, busca=None):
    condicoes, params = [], []
    protocolos_pedidos, servicos_pedidos = _filtros_separados(protocolo, servico_)
    for coluna, ip in (("origem", origem), ("destino", destino)):
        if ip:
            linha = conn.execute("SELECT id FROM enderecos WHERE ip = ?", (ip,)).fetchone()
            if linha is None:
                return None
            condicoes.append(f"r.{coluna} = ?")
            params.append(linha[0])
    if protocolos_pedidos:
        condicoes.append(f"r.protocolo IN ({','.join('?' * len(protocolos_pedidos))})")
        params += sorted(protocolos_pedidos)
    if servicos_pedidos:
        condicoes.append(f"servico(r.protocolo, r.porta_origem, r.porta_destino) IN ({','.join('?' * len(servicos_pedidos))})")
        params += sorted(servicos_pedidos)
    de = "FROM registros r"
    busca = (busca or "").strip().lower()
    if busca:
        de += " LEFT JOIN enderecos o ON o.id = r.origem LEFT JOIN enderecos d ON d.id = r.destino"
        condicoes.append("contem(?, o.ip, o.nome, d.ip, d.nome, r.protocolo, r.porta_origem, r.porta_destino)")
        params.append(busca)
    return de, (" WHERE " + " AND ".join(condicoes)) if condicoes else "", params


COLUNAS = "r.id, r.inicio, r.fim, r.origem, r.destino, r.protocolo, r.porta_origem, r.porta_destino, r.pacotes, r.bytes"


def _ponta(ip, porta):
    if ip is None:
        return "?"
    if porta is None:
        return ip
    return f"[{ip}]:{porta}" if ":" in ip else f"{ip}:{porta}"


def com_nome(texto, nome):
    return f"{texto} ({nome})" if nome else texto


def data_hora(momento_us):
    segundos, micro = divmod(momento_us, 1_000_000)
    return datetime.fromtimestamp(segundos).replace(microsecond=micro)


def descrever(protocolo, origem, destino, porta_origem, porta_destino, pacotes, tamanho,
              nome_origem=None, nome_destino=None):
    s = servico(protocolo, porta_origem, porta_destino)
    rotulo = f"{PROTOCOLOS[protocolo]} [{SERVICOS[s]}]" if s else PROTOCOLOS[protocolo]
    medida = f"{tamanho} B" if pacotes <= 1 else f"{tamanho} B no total, {pacotes} pacotes agrupados"
    return (f"{rotulo} {com_nome(_ponta(origem, porta_origem), nome_origem)} -> "
            f"{com_nome(_ponta(destino, porta_destino), nome_destino)} ({medida})")


def _registro(linha, nomes):
    id_, inicio, fim, o, d, protocolo, po, pd, pacotes, tamanho = linha
    if not (protocolo in COM_PORTAS and (po or pd)):
        po = pd = None
    origem, nome_origem = nomes.get(o, (None, None))
    destino, nome_destino = nomes.get(d, (None, None))
    return {
        "id": id_, "momento": inicio / 1_000_000, "momento_us": inicio, "fim_us": fim,
        "agrupado": pacotes > 1,
        "origem": origem, "destino": destino, "nome_origem": nome_origem, "nome_destino": nome_destino,
        "protocolo": PROTOCOLOS[protocolo], "servico": SERVICOS[servico(protocolo, po, pd)],
        "porta_origem": po, "porta_destino": pd, "pacotes": pacotes, "tamanho": tamanho,
        "resumo": descrever(protocolo, origem, destino, po, pd, pacotes, tamanho),
    }


def _registros(conn, linhas, nomes=None):
    if nomes is None:
        nomes = nomes_enderecos(conn, {x for l in linhas for x in (l[3], l[4])})
    return [_registro(l, nomes) for l in linhas]


def listar(conn, origem=None, destino=None, protocolo=None, limite=100, pagina=1, servico_=None, busca=None):
    consulta = _preparar_consulta(conn, origem, destino, protocolo, servico_, busca)
    if consulta is None:
        return []
    de, onde, params = consulta
    linhas = conn.execute(f"SELECT {COLUNAS} {de}{onde} ORDER BY r.id DESC LIMIT ? OFFSET ?",
                          params + [limite, (pagina - 1) * limite]).fetchall()
    return _registros(conn, linhas)


BYTES_POR_LINHA_NOMES = 40
AVISO_LOG_BYTES = 50 * 1024 * 1024


def _horarios(inicio, fim):
    a = data_hora(inicio)
    if fim <= inicio:
        return f"{a:%H:%M:%S.%f}"
    b = data_hora(fim)
    outro_dia = f"{b:%d/%m} " if b.date() != a.date() else ""
    return f"{a:%H:%M:%S.%f}-{outro_dia}{b:%H:%M:%S.%f}"


def contar(conn, origem=None, destino=None, protocolo=None, servico_=None, busca=None):
    consulta = _preparar_consulta(conn, origem, destino, protocolo, servico_, busca)
    if consulta is None:
        return {"total": 0, "bytes_estimados": 0, "exato": True}
    de, onde, params = consulta
    total = conn.execute(f"SELECT COUNT(*) {de}{onde}", params).fetchone()[0]
    amostra = conn.execute(f"SELECT {COLUNAS} {de}{onde} ORDER BY r.id DESC LIMIT 300", params).fetchall()
    media = 0
    if amostra:
        nomes = nomes_enderecos(conn, {x for l in amostra for x in (l[3], l[4])})
        media = sum(len(_horarios(r["momento_us"], r["fim_us"])) + len(r["resumo"]) + 2
                    for r in _registros(conn, amostra, nomes)) / len(amostra)
    return {"total": total, "bytes_estimados": int(total * media), "exato": True}


def buscar(conn, id_):
    linha = conn.execute(f"SELECT {COLUNAS} FROM registros r WHERE r.id = ?", (id_,)).fetchone()
    return _registros(conn, [linha])[0] if linha else None


def marcar_inicio_captura(conn):
    with conn:
        for nome in GRUPOS:
            conn.execute(f"DELETE FROM base_{nome}")
            conn.execute(f"INSERT INTO base_{nome} SELECT * FROM totais_{nome}")
        conn.execute("DELETE FROM marcas")
        conn.execute("INSERT INTO marcas VALUES ('inicio', ?)", (time.time_ns() // 1000,))


def marcar_fim_captura(conn):
    with conn:
        conn.execute("INSERT OR REPLACE INTO marcas VALUES ('fim', ?)", (time.time_ns() // 1000,))


def marcas(conn):
    return dict(conn.execute("SELECT nome, momento FROM marcas"))


def _resumo(conn, desde_a_marca):
    def consulta(nome, colunas):
        if not desde_a_marca:
            return f"SELECT chave, {', '.join(colunas)} FROM totais_{nome}"
        diferencas = ", ".join(f"t.{c} - COALESCE(b.{c}, 0) AS {c}" for c in colunas)
        return (f"SELECT t.chave AS chave, {diferencas} FROM totais_{nome} t "
                f"LEFT JOIN base_{nome} b ON b.chave = t.chave "
                "WHERE t.pacotes > COALESCE(b.pacotes, 0)")

    protocolos = conn.execute(consulta("protocolo", ["pacotes", "bytes"]) + " ORDER BY pacotes DESC").fetchall()
    servicos = conn.execute(consulta("servico", ["pacotes"]) + " ORDER BY pacotes DESC LIMIT 12")

    def principais(grupo):
        sql = (f"SELECT e.ip, e.nome, x.pacotes FROM ({consulta(grupo, ['pacotes'])}) x "
               "JOIN enderecos e ON e.id = x.chave ORDER BY x.pacotes DESC LIMIT 5")
        return [{grupo: ip, "nome": nome or None, "quantidade": n} for ip, nome, n in conn.execute(sql)]

    return {
        "total_pacotes": sum(l[1] for l in protocolos),
        "volume_bytes": sum(l[2] for l in protocolos),
        "protocolos": [{"protocolo": PROTOCOLOS[l[0]], "quantidade": l[1]} for l in protocolos],
        "servicos": [{"servico": SERVICOS[k], "quantidade": n} for k, n in servicos],
        "principais_origens": principais("origem"),
        "principais_destinos": principais("destino"),
    }


def estatisticas(conn):
    m = marcas(conn)
    captura = None
    if "inicio" in m:
        captura = {"inicio_us": m["inicio"], "fim_us": m.get("fim"), **_resumo(conn, True)}
    return {**_resumo(conn, False), "captura": captura}


def tamanho_banco():
    arquivos = (ARQUIVO_DB, Path(f"{ARQUIVO_DB}-wal"))
    return sum(a.stat().st_size for a in arquivos if a.exists())


def exportar_log(conn, arquivo_saida, origem=None, protocolo=None, destino=None, nomes=False, servico_=None, busca=None):
    consulta = _preparar_consulta(conn, origem, destino, protocolo, servico_, busca)
    Path(arquivo_saida).parent.mkdir(parents=True, exist_ok=True)
    usados = set()

    with open(arquivo_saida, "w", encoding="utf-8", buffering=1 << 20) as f:
        if consulta is None:
            return arquivo_saida
        de, onde, params = consulta
        dia = None
        cursor = conn.execute(f"SELECT {COLUNAS} {de}{onde} ORDER BY r.id", params)
        enderecos = nomes_enderecos(conn)
        visiveis = enderecos if nomes else {k: (ip, None) for k, (ip, _) in enderecos.items()}
        while lote := cursor.fetchmany(5000):
            for linha in lote:
                inicio, fim, o, d = linha[1], linha[2], linha[3], linha[4]
                quando = data_hora(inicio)
                if quando.date() != dia:
                    dia = quando.date()
                    f.write(f"\n===== {quando:%d/%m/%Y} (UTC{quando.astimezone():%z}) =====\n")
                if nomes:
                    usados.update((o, d))
                f.write(f"{_horarios(inicio, fim)} {_registro(linha, visiveis)['resumo']}\n")

        if nomes:
            f.write("\n===== Relação IP -> nome (consultas DNS reversas) =====\n")
            completos = dict(conn.execute("SELECT id, nome_completo FROM enderecos"))
            for numero in sorted(usados - {0}, key=lambda n: enderecos[n][0]):
                ip, nome = enderecos[numero]
                if nome:
                    completo = completos.get(numero)
                    f.write(f"{ip} -> {nome}" + (f" [{completo}]" if completo and completo != nome else "") + "\n")
    return arquivo_saida


def protocolos_usados(conn):
    def consulta(tabela, nomes):
        linhas = conn.execute(f"SELECT chave, pacotes FROM {tabela} WHERE pacotes > 0 ORDER BY pacotes DESC").fetchall()
        return [{"nome": nomes[c], "quantidade": q} for c, q in linhas if c < len(nomes) and nomes[c]]
    return {"protocolos": consulta("totais_protocolo", PROTOCOLOS), "servicos": consulta("totais_servico", SERVICOS)}


def ler_config(conn, nome, padrao):
    linha = conn.execute("SELECT valor FROM config WHERE nome = ?", (nome,)).fetchone()
    return linha[0] if linha else padrao


def gravar_config(conn, nome, valor):
    with conn:
        conn.execute("INSERT OR REPLACE INTO config VALUES (?, ?)", (nome, valor))


def arquivos_de_log():
    if not PASTA_LOGS.is_dir():
        return []
    return [a for a in PASTA_LOGS.iterdir() if a.is_file() and a.suffix in (".html", ".log")]


def apagar_dados(conn):
    apagados = conn.execute("SELECT COALESCE(SUM(pacotes), 0) FROM totais_protocolo").fetchone()[0]
    with conn:
        tabelas = ["registros", "enderecos", "marcas"]
        tabelas += [f"{tipo}_{nome}" for tipo in ("totais", "base") for nome in GRUPOS]
        for tabela in tabelas:
            conn.execute(f"DELETE FROM {tabela}")
    conn.execute("VACUUM")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    for arquivo in arquivos_de_log():
        arquivo.unlink()

    return apagados
