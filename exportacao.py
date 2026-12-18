"""
Exportação do log em HTML: um arquivo só, que abre em qualquer navegador sem o Wyrmwatch, com
busca, filtros por protocolo e serviço, ordenação e páginas. É o formato padrão da página Logs.

Como se liga ao resto: o servidor.py chama `exportar_html` na rota /export. Os filtros e a leitura dos
registros são os mesmos do banco.py (`_preparar_consulta`), então o HTML mostra exatamente o que o
log em texto (`banco.exportar_log`) mostraria. O modelo da página fica neste arquivo, em MODELO,
para o executável não precisar de arquivos extras.
"""
import json
from datetime import datetime
from pathlib import Path

import banco
from protocolos import COM_PORTAS, PROTOCOLOS, SERVICOS, servico

LIMITE_REGISTROS = 1_000_000      # acima disso o HTML ficaria grande demais (cerca de 48 MB por milhão); o servidor usa o log em texto

MODELO = r"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wyrmwatch - log da captura</title>
<style>
:root { --fundo:#f6f8fb; --cartao:#ffffff; --texto:#1b2430; --fraco:#5b6776; --linha:#dde3ec; --destaque:#1f5fbf; --faixa:#f0f4fa; }
:root[data-tema="dark"] { --fundo:#10151c; --cartao:#171e28; --texto:#e4e9f0; --fraco:#93a0b1; --linha:#2a3340; --destaque:#6aa5ff; --faixa:#1c2430; }
* { box-sizing: border-box; }
body { margin:0; background:var(--fundo); color:var(--texto); font:14px/1.45 system-ui, "Segoe UI", sans-serif; }
main { max-width:1200px; margin:0 auto; padding:20px 16px 40px; }
.topo { display:flex; justify-content:space-between; align-items:center; gap:12px; }
h1 { font-size:20px; margin:0 0 2px; } .sub { color:var(--fraco); margin:0 0 16px; }
.resumo { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:10px; margin-bottom:14px; }
.resumo div { background:var(--cartao); border:1px solid var(--linha); border-radius:8px; padding:10px 12px; }
.resumo small { color:var(--fraco); display:block; } .resumo strong { font-size:18px; }
.filtros { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:10px; }
input, select, button { font:inherit; color:var(--texto); background:var(--cartao); border:1px solid var(--linha); border-radius:6px; padding:6px 9px; }
input[type=search] { flex:1; min-width:220px; } button { cursor:pointer; } button:disabled { opacity:.4; cursor:default; }
.tabela { overflow-x:auto; background:var(--cartao); border:1px solid var(--linha); border-radius:8px; }
table { border-collapse:collapse; width:100%; }
th, td { padding:7px 10px; text-align:left; white-space:nowrap; border-bottom:1px solid var(--linha); }
th { cursor:pointer; user-select:none; background:var(--faixa); position:sticky; top:0; } th:hover { color:var(--destaque); }
tbody tr:nth-child(even) { background:var(--faixa); } td.n { text-align:right; font-variant-numeric:tabular-nums; }
.tag { display:inline-block; padding:1px 7px; border-radius:10px; border:1px solid var(--linha); font-size:12px; }
.pag { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-top:10px; color:var(--fraco); }
.pag input { width:70px; }
</style>
</head>
<body>
<main>
  <div class="topo">
    <h1>Log da captura</h1>
    <button id="tema" type="button">Modo escuro</button>
  </div>
  <p class="sub" id="sub"></p>
  <div class="resumo" id="resumo"></div>
  <div class="filtros">
    <input type="search" id="busca" placeholder="Buscar por IP, nome, porta, protocolo ou serviço">
    <select id="fproto"><option value="">Todos os protocolos</option></select>
    <select id="fserv"><option value="">Todos os serviços</option></select>
  </div>
  <div class="tabela"><table>
    <thead><tr id="cab"></tr></thead><tbody id="corpo"></tbody>
  </table></div>
  <div class="pag">
    <button id="ant">Anterior</button><button id="prox">Próxima</button>
    <span id="pos"></span><span>Ir para a página</span><input type="number" id="ir" min="1">
  </div>
</main>
<script>
const D = /*DADOS*/;
const POR_PAGINA = 100;
const COLUNAS = [["Início"], ["Duração"], ["Protocolo"], ["Serviço"], ["Origem"], ["Destino"], ["Pacotes", "n"], ["Tamanho", "n"]];
const $ = id => document.getElementById(id);
const dh = ms => { const d = new Date(ms); const p = (n, t = 2) => String(n).padStart(t, "0");
  return `${p(d.getDate())}/${p(d.getMonth() + 1)} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`; };
const bytes = n => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1).replace(".", ",") + " KB"
  : n < 1073741824 ? (n / 1048576).toFixed(1).replace(".", ",") + " MB" : (n / 1073741824).toFixed(2).replace(".", ",") + " GB";
const dur = ms => ms <= 0 ? "-" : ms < 1000 ? ms + " ms" : ms < 60000 ? (ms / 1000).toFixed(1).replace(".", ",") + " s" : Math.floor(ms / 60000) + " min " + Math.round(ms % 60000 / 1000) + " s";
const ponta = (e, p) => { const [ip, nome] = D.e[e]; const base = (nome ? nome + " (" + ip + ")" : ip); return p ? base + ":" + p : base; };
// linha: [inicio_ms, duracao_ms, proto, serv, origem, porta_origem, destino, porta_destino, pacotes, bytes]
let visiveis = D.r.map((_, i) => i), ordem = [0, -1], pagina = 1, textos = null;
const valor = (i, c) => { const r = D.r[i]; switch (c) { case 0: return r[0]; case 1: return r[1]; case 2: return D.p[r[2]];
  case 3: return D.s[r[3]]; case 4: return ponta(r[4], r[5]); case 5: return ponta(r[6], r[7]); case 6: return r[8]; default: return r[9]; } };
function filtrar() {
  const q = $("busca").value.trim().toLowerCase(), fp = $("fproto").value, fs = $("fserv").value;
  if (q && !textos) textos = D.r.map((_, i) => (valor(i, 4) + " " + valor(i, 5) + " " + D.p[D.r[i][2]] + " " + D.s[D.r[i][3]]).toLowerCase());
  visiveis = [];
  for (let i = 0; i < D.r.length; i++) {
    const r = D.r[i];
    if (fp && D.p[r[2]] !== fp) continue;
    if (fs && D.s[r[3]] !== fs) continue;
    if (q && !textos[i].includes(q)) continue;
    visiveis.push(i);
  }
  ordenar(); pagina = 1; desenhar();
}
function ordenar() {
  const [c, s] = ordem;
  visiveis.sort((a, b) => { const x = valor(a, c), y = valor(b, c);
    return (x < y ? -1 : x > y ? 1 : 0) * s || a - b; });
}
function desenhar() {
  const paginas = Math.max(1, Math.ceil(visiveis.length / POR_PAGINA)); pagina = Math.min(pagina, paginas);
  const corpo = $("corpo"); corpo.textContent = "";
  for (const i of visiveis.slice((pagina - 1) * POR_PAGINA, pagina * POR_PAGINA)) {
    const r = D.r[i], tr = document.createElement("tr");
    const celulas = [dh(r[0]), dur(r[1]), D.p[r[2]], D.s[r[3]] || "-", ponta(r[4], r[5]), ponta(r[6], r[7]), r[8].toLocaleString("pt-BR"), bytes(r[9])];
    celulas.forEach((t, k) => { const td = document.createElement("td"); if (k === 6 || k === 7) td.className = "n";
      if (k === 2 || k === 3) { const s = document.createElement("span"); s.className = "tag"; s.textContent = t; td.append(s); } else td.textContent = t;
      tr.append(td); });
    corpo.append(tr);
  }
  $("pos").textContent = `Página ${pagina} de ${paginas} · ${visiveis.length.toLocaleString("pt-BR")} registros`;
  $("ant").disabled = pagina <= 1; $("prox").disabled = pagina >= paginas; $("ir").max = paginas;
}
const total = D.r.reduce((a, r) => [a[0] + r[8], a[1] + r[9]], [0, 0]);
let t0 = Infinity, t1 = 0;
for (const r of D.r) { if (r[0] < t0) t0 = r[0]; if (r[0] + r[1] > t1) t1 = r[0] + r[1]; }
$("sub").textContent = D.r.length ? `Exportado em ${D.g}. ${D.f}. Período: ${dh(t0)} a ${dh(t1)} (horário do computador que abrir o arquivo).`
  : `Exportado em ${D.g}. ${D.f}. Nenhum registro combina com esses filtros.`;
$("resumo").innerHTML = "";
[["Registros", D.r.length.toLocaleString("pt-BR")], ["Pacotes", total[0].toLocaleString("pt-BR")], ["Volume", bytes(total[1])], ["Endereços", D.e.length.toLocaleString("pt-BR")]]
  .forEach(([k, v]) => { const d = document.createElement("div"); d.innerHTML = "<small></small><strong></strong>"; d.children[0].textContent = k; d.children[1].textContent = v; $("resumo").append(d); });
[...new Set(D.r.map(r => D.p[r[2]]))].sort().forEach(n => $("fproto").add(new Option(n, n)));
[...new Set(D.r.map(r => D.s[r[3]]).filter(Boolean))].sort().forEach(n => $("fserv").add(new Option(n, n)));
COLUNAS.forEach(([nome], c) => { const th = document.createElement("th"); th.textContent = nome; if (c >= 6) th.style.textAlign = "right";
  th.onclick = () => { ordem = [c, ordem[0] === c ? -ordem[1] : 1]; ordenar(); desenhar(); }; $("cab").append(th); });
$("busca").oninput = filtrar; $("fproto").onchange = filtrar; $("fserv").onchange = filtrar;
$("ant").onclick = () => { pagina--; desenhar(); }; $("prox").onclick = () => { pagina++; desenhar(); };
$("ir").onchange = e => { pagina = Math.max(1, +e.target.value || 1); desenhar(); e.target.value = ""; };
const btnTema = $("tema");
const aplicarTema = t => {
  document.documentElement.dataset.tema = t;
  btnTema.textContent = t === "dark" ? "Modo claro" : "Modo escuro";
  try { localStorage.setItem("wyrmwatch_tema", t); } catch {}
};
const temaInicial = (() => {
  try { return localStorage.getItem("wyrmwatch_tema"); } catch {}
})() || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
aplicarTema(temaInicial);
btnTema.onclick = () => aplicarTema(document.documentElement.dataset.tema === "dark" ? "light" : "dark");
ordenar(); desenhar();
</script>
</body>
</html>
"""


def descrever_filtros(origem, destino, protocolo, servico_, busca):
    """Frase com os filtros usados, mostrada no alto da página."""
    partes = [f"{nome}: {valor}" for nome, valor in
              (("origem", origem), ("destino", destino), ("protocolo", protocolo), ("serviço", servico_), ("busca", busca)) if valor]
    return "Filtros: " + (", ".join(partes) if partes else "nenhum (todos os registros)")


def exportar_html(conn, arquivo_saida, origem=None, protocolo=None, destino=None, nomes=False, servico_=None, busca=None):
    """Grava o HTML com os registros que combinam com os filtros e devolve o caminho do arquivo."""
    consulta = banco._preparar_consulta(conn, origem, destino, protocolo, servico_, busca)
    enderecos, posicao = [], {}
    protocolos, serv_usados = [], []
    ip_protocolo, ip_servico = {}, {}
    linhas = []
    if consulta is not None:
        de, onde, params = consulta
        cursor = conn.execute(f"SELECT {banco.COLUNAS} {de}{onde} ORDER BY r.id", params)
        todos = banco.nomes_enderecos(conn)      # lido depois de abrir a consulta: mesmo instante do banco
        while lote := cursor.fetchmany(5000):
            for _, inicio, fim, o, d, protocolo_id, po, pd, pacotes, tamanho in lote:
                for x in (o, d):
                    if x not in posicao:
                        posicao[x] = len(enderecos)
                        ip, nome = todos.get(x, ("-", None))
                        enderecos.append([ip, nome if nomes else None])
                com_portas = protocolo_id in COM_PORTAS and (po or pd)
                po, pd = (po, pd) if com_portas else (None, None)
                nome_protocolo = PROTOCOLOS[protocolo_id]
                nome_servico = SERVICOS[servico(protocolo_id, po, pd)]
                if nome_protocolo not in ip_protocolo:
                    ip_protocolo[nome_protocolo] = len(protocolos)
                    protocolos.append(nome_protocolo)
                if nome_servico not in ip_servico:
                    ip_servico[nome_servico] = len(serv_usados)
                    serv_usados.append(nome_servico)
                linhas.append([inicio // 1000, (fim - inicio) // 1000, ip_protocolo[nome_protocolo], ip_servico[nome_servico],
                               posicao[o], po or 0, posicao[d], pd or 0, pacotes, tamanho])

    dados = {"g": datetime.now().strftime("%d/%m/%Y %H:%M"), "f": descrever_filtros(origem, destino, protocolo, servico_, busca),
             "e": enderecos, "p": protocolos, "s": serv_usados, "r": linhas}
    texto = json.dumps(dados, separators=(",", ":"), ensure_ascii=False).replace("</", "<\\/")
    Path(arquivo_saida).parent.mkdir(parents=True, exist_ok=True)
    Path(arquivo_saida).write_text(MODELO.replace("/*DADOS*/", texto), encoding="utf-8")
    return arquivo_saida
