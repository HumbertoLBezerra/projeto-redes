// ============================================================================
// comum.js - funções e menu lateral que TODAS as páginas usam.
// Como se liga: cada página .html carrega /estilo.css e este arquivo; depois roda o script
// dela. Aqui ficam: atalhos ($, criar), formatação (tamanho, numero, horario...), chamadas
// à API (api), gráficos (desenharArea, rosca), as dicas ao passar o mouse em protocolos e serviços
// (DICAS, comDica, pilula), a coloração do texto do terminal (colorirTexto), o menu lateral e o
// botão Encerrar programa.
// Mexeu aqui? Teste as seis páginas, porque todas dependem destas funções.
// ============================================================================
const $ = id => document.getElementById(id);

// chamada à API: devolve o JSON ou levanta erro com a mensagem do servidor
async function api(url, opcoes) {
  const r = await fetch(url, opcoes);
  const dados = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof dados.detail === "string" ? dados.detail : "Erro " + r.status);
  return dados;
}

// textContent evita que dados capturados sejam interpretados como HTML
function criar(tag, texto, classe) {
  const e = document.createElement(tag);
  if (texto !== undefined) e.textContent = texto;
  if (classe) e.className = classe;
  return e;
}

// bytes -> texto legível (KB, MB, GB)
function tamanho(b) {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (b >= 1024 && i < 4) { b /= 1024; i++; }
  return b.toFixed(i ? 1 : 0).replace(".", ",") + " " + u[i];
}

// bytes legíveis (KB, MB, GB...) e, a partir de 1 KB, o valor exato no balão ao passar o mouse
function celulaBytes(b) {
  const td = criar("td", tamanho(b));
  if (b >= 1024) td.title = numero(b) + " bytes";
  return td;
}

// tempo entre o primeiro e o último pacote de um registro (microssegundos), em texto curto
function duracaoRegistro(inicioUs, fimUs) {
  const d = Math.max(0, fimUs - inicioUs);
  if (d === 0) return "-";
  if (d < 1000) return "< 1 ms";
  if (d < 1_000_000) return Math.round(d / 1000) + " ms";
  const s = d / 1_000_000;
  if (s < 60) return s.toFixed(1).replace(".", ",") + " s";
  return Math.floor(s / 60) + " min " + Math.round(s % 60) + " s";
}

// número com separador de milhar em português
const numero = n => n.toLocaleString("pt-BR");
// 'ip (nome)' quando há nome DNS; senão só o ip
const comNome = (ip, nome) => ip && nome ? `${ip} (${nome})` : ip;

// segundos -> hh:mm:ss
function duracao(segundos) {
  const t = Math.max(0, Math.floor(segundos));
  return [t / 3600, t / 60 % 60, t % 60].map(n => String(Math.floor(n)).padStart(2, "0")).join(":");
}

// microssegundos -> data local (dd/mm/aaaa)
const dia = us => new Date(Math.floor(us / 1000)).toLocaleDateString("pt-BR");

// horário com microssegundos
function horario(us) {
  const d = new Date(Math.floor(us / 1000));
  return d.toLocaleTimeString("pt-BR", { hour12: false }) + "." + String(us % 1000000).padStart(6, "0");
}

// repete só depois que a chamada anterior terminou
function repetir(funcao, ms) {
  (async function ciclo() {
    try { await funcao(); }
    catch (e) { if ($("estado")) { $("estado").textContent = "Sem resposta do servidor"; $("estado").className = ""; } }
    setTimeout(ciclo, ms);
  })();
}

// mostra no topo da página se a captura está rodando, parando ou parada
function mostrarEstado(s) {
  $("estado").textContent = s.parando ? "Parando..." : !s.capturando ? "Parado" : s.pronto ? "● Capturando" : "Iniciando...";
  $("estado").className = s.capturando ? "ativo" : "";
}

// preenche duas listas de etiquetas marcáveis: todos os protocolos (vêm do pacote) e todos os serviços
// (deduzidos da porta) que o programa reconhece. O resumo ("resumo-" + id) mostra quantos estão marcados.
async function opcoesDeProtocolo(idProtocolo, idServico) {
  const { protocolos, servicos } = await api("/protocolos");
  for (const [id, nomes] of [[idProtocolo, protocolos], [idServico, servicos]]) {
    $(id).append(...nomes.map(n => {
      const rotulo = criar("label", undefined, "etiqueta"), caixa = criar("input");
      caixa.type = "checkbox";
      caixa.value = n;
      caixa.onchange = () => {
        const q = marcados(id).length;
        $("resumo-" + id).textContent = q ? `(${q} ${q === 1 ? "marcado" : "marcados"})` : "(todos)";
      };
      rotulo.append(caixa, n);
      return comDica(rotulo, n);
    }));
  }
}

// nomes marcados em uma lista de etiquetas (nenhum = todos)
const marcados = id => [...$(id).querySelectorAll("input:checked")].map(c => c.value);

// ---------------------------------------------------------------- dicas de protocolos e serviços
// Texto curto e simples de cada protocolo (o que vem no pacote) e serviço (o que a porta indica).
// Aparece num pequeno balão quando o mouse passa por cima de qualquer etiqueta que tenha data-dica.
const DICAS = {
  // protocolos
  TCP: "Conexão confiável: confirma cada pedaço recebido. É a base da web, do e-mail e do SSH.",
  UDP: "Envio rápido, sem conexão nem confirmação. Usado em DNS, vídeo, jogos e chamadas.",
  ICMP: "Mensagens de controle e teste da rede (IPv4). É o protocolo do ping.",
  ICMPv6: "O ICMP do IPv6: ping e também a descoberta de vizinhos e roteadores.",
  ARP: "Pergunta na rede local: quem tem este IP? Serve para descobrir o endereço físico (MAC).",
  IGMP: "Controla grupos de multicast: quem quer receber o mesmo fluxo, como TV por IP.",
  GRE: "Túnel que leva outros protocolos dentro do IP (VPNs e redes virtuais).",
  ESP: "Parte do IPsec: carrega os dados criptografados de uma VPN.",
  AH: "Parte do IPsec: confirma que o pacote é autêntico, sem criptografar.",
  SCTP: "Transporte parecido com o TCP, com várias trilhas na mesma conexão (telefonia).",
  OSPF: "Roteadores trocam rotas entre si para achar o melhor caminho.",
  PIM: "Roteamento de multicast entre roteadores.",
  VRRP: "Dois roteadores dividem um IP para que um assuma se o outro cair.",
  L2TP: "Túnel usado em VPNs, geralmente junto com o IPsec.",
  LLDP: "Equipamentos de rede (switches, telefones IP) anunciam quem são aos vizinhos.",
  EAPOL: "Autenticação para entrar na rede (Wi-Fi WPA e 802.1X).",
  PPPoE: "Conexão com login e senha sobre Ethernet, comum em provedores de internet.",
  STP: "Evita laços entre switches desligando caminhos repetidos.",
  OUTRO: "Protocolo que o programa não classifica.",
  // serviços (deduzidos pela porta: são uma indicação, não uma prova)
  DNS: "Traduz nomes de sites em IPs. Porta 53.",
  HTTP: "Páginas web sem criptografia. Portas 80 e 8080.",
  HTTPS: "Web criptografada, quase todos os sites de hoje. Portas 443 e 8443.",
  QUIC: "Web moderna sobre UDP (base do HTTP/3), criada pelo Google. Porta 443/UDP.",
  DHCP: "Entrega IP automaticamente aos aparelhos da rede. Portas 67 e 68.",
  NTP: "Acerta o relógio pela rede. Porta 123.",
  SSH: "Acesso remoto seguro ao terminal. Porta 22.",
  FTP: "Transferência de arquivos, sem criptografia. Portas 20 e 21.",
  TFTP: "FTP simplificado, usado em equipamentos de rede. Porta 69.",
  Telnet: "Acesso remoto antigo, sem criptografia. Porta 23.",
  SMTP: "Envio de e-mail. Portas 25, 465 e 587.",
  POP3: "Baixa o e-mail do servidor para o aparelho. Portas 110 e 995.",
  IMAP: "Lê o e-mail mantendo-o no servidor. Portas 143 e 993.",
  SNMP: "Monitora e gerencia equipamentos de rede. Portas 161 e 162.",
  LDAP: "Consulta a diretórios de usuários, como o Active Directory. Portas 389 e 636.",
  Kerberos: "Login seguro em redes corporativas. Porta 88.",
  SMB: "Compartilhamento de arquivos e impressoras do Windows. Portas 139 e 445.",
  NetBIOS: "Nomes e serviços antigos do Windows na rede local. Portas 137 e 138.",
  RDP: "Área de trabalho remota do Windows. Porta 3389.",
  VNC: "Controle remoto da tela de outro computador. Porta 5900.",
  mDNS: "Descobre nomes na rede local sem servidor DNS (impressoras, Chromecast, Apple). Porta 5353.",
  LLMNR: "Resolve nomes na rede local do Windows. Porta 5355.",
  SSDP: "Descoberta de aparelhos na rede, como TVs e roteadores (UPnP). Porta 1900.",
  SIP: "Inicia e encerra chamadas de voz pela internet. Portas 5060 e 5061.",
  STUN: "Ajuda aparelhos atrás de roteador a descobrir o IP público em chamadas. Porta 3478.",
  MQTT: "Mensagens leves de sensores e aparelhos IoT. Portas 1883 e 8883.",
  MySQL: "Banco de dados MySQL. Porta 3306.",
  PostgreSQL: "Banco de dados PostgreSQL. Porta 5432.",
  MongoDB: "Banco de dados MongoDB. Porta 27017.",
  Redis: "Banco em memória, muito usado como cache. Porta 6379.",
  BGP: "Troca de rotas entre provedores da internet. Porta 179.",
  Syslog: "Envio de registros (logs) de sistemas e equipamentos. Porta 514.",
  OpenVPN: "VPN OpenVPN. Porta 1194.",
  WireGuard: "VPN moderna e leve. Porta 51820.",
  "IPsec-IKE": "Negocia as chaves de uma VPN IPsec. Portas 500 e 4500.",
  "DNS-TLS": "DNS criptografado (DoT). Porta 853.",
  // camadas (modelos TCP/IP e OSI)
  "Aplicação": "Camada onde residem as aplicações de rede e seus protocolos (ex.: HTTP, DNS, SMTP).",
  "Transporte": "Transporta mensagens da camada de aplicação entre pontos finais da aplicação (ex.: TCP, UDP).",
  "Internet": "Movimenta datagramas de um hospedeiro para outro através da rede (ex.: IP, ICMP).",
  "Acesso à Rede": "Movimenta quadros de um nó para o próximo nó ao longo da rota (ex.: Ethernet, Wi-Fi, ARP).",
  "L7 Aplicação": "Onde residem as aplicações de rede e seus protocolos (HTTP, DNS, SMTP).",
  "L6 Apresentação": "Permite interpretar o significado dos dados trocados, com serviços como compressão, criptografia e descrição de dados.",
  "L5 Sessão": "Delimita e sincroniza a troca de dados, incluindo pontos de verificação (checkpointing) e recuperação.",
  "L4 Transporte": "Transporta mensagens da camada de aplicação entre os pontos finais (TCP, UDP).",
  "L3 Rede": "Movimenta datagramas de um hospedeiro para outro através da rede (IP).",
  "L2 Enlace": "Movimenta quadros de um nó para o próximo nó ao longo da rota (Ethernet, Wi-Fi)."
};

// marca um elemento para mostrar o balão com a explicação do protocolo/serviço (se houver)
function comDica(elemento, nome) {
  if (DICAS[nome]) { elemento.dataset.dica = nome; elemento.classList.add("tem-dica"); }
  return elemento;
}

// etiqueta (pill) de protocolo ou serviço já com a dica
const pilula = (nome, classe) => comDica(criar("span", nome, classe), nome);

// um único balão para a página toda; ele segue o elemento sob o mouse (ou com o foco do teclado)
const balao = criar("div");
balao.id = "dica";
balao.hidden = true;
document.body.append(balao);
let balaoDe = null;

// mostra o balão perto do elemento, sem sair da janela
function mostrarBalao(alvo) {
  balaoDe = alvo;
  balao.replaceChildren(criar("b", alvo.dataset.dica), criar("span", DICAS[alvo.dataset.dica]));
  balao.hidden = false;
  const r = alvo.getBoundingClientRect(), w = balao.offsetWidth, h = balao.offsetHeight;
  const x = Math.min(Math.max(8, r.left), innerWidth - w - 8);
  const y = r.bottom + 10 + h > innerHeight ? r.top - h - 10 : r.bottom + 10;
  balao.style.left = x + "px";
  balao.style.top = Math.max(8, y) + "px";
}
function esconderBalao() { balao.hidden = true; balaoDe = null; }
document.addEventListener("mouseover", e => {
  const alvo = e.target.closest ? e.target.closest("[data-dica]") : null;
  if (alvo && alvo !== balaoDe) mostrarBalao(alvo);
  else if (!alvo) esconderBalao();
});
document.addEventListener("focusin", e => { if (e.target.closest && e.target.closest("[data-dica]")) mostrarBalao(e.target.closest("[data-dica]")); });
document.addEventListener("focusout", esconderBalao);
document.addEventListener("scroll", esconderBalao, true);

// ---------------------------------------------------------------- cores do texto do terminal
// Programas que mandam cores ANSI (ESC[31m...) são respeitados. Quando não mandam (a maioria dos
// comandos de rede), destacamos por padrão: IPs, MACs, tempos, estados bons/ruins e títulos.
const ANSI = /\x1b\[([0-9;]*)m/g;
const OUTRAS_ESCAPES = /\x1b\[[0-9;?]*[A-Za-ln-z]|\x1b\][^\x07]*\x07/g;
const PADROES = [
  ["t-cab",   /^(?:Netid|State|Proto|Kernel|Destination|Iface|Active|Conex|Nome|Name|Interface|Rede|Network|PID|Image)\b.*$/i],
  ["t-titulo", /^\S[^\n]*:\s*$/],
  ["t-chave", /^\s*[A-Za-zÀ-ÿ][A-Za-zÀ-ÿ0-9 _\-()\/]{1,45}?(?:\. )*\.?\s*:(?=\s)/],
  ["t-mac",   /\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b/i],
  ["t-ip",    /\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?\b|\bfe80::[0-9a-f:]*|\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b/i],
  ["t-ms",    /\b\d+(?:[.,]\d+)?\s?ms\b/i],
  ["t-erro",  /\b(?:DOWN|FAILED|failed|error|erro|unreachable|refused|recusad[ao]|timed out|timeout|denied|negado|inacess[ií]vel|n[aã]o encontrad[ao]|not found|No such file|100% packet loss|Esgotado o tempo)\b/i],
  ["t-ok",    /\b(?:UP|LISTEN|LISTENING|ESTAB|ESTABLISHED|RUNNING|ok|success|conclu[ií]do)\b/],
  ["t-aviso", /\b(?:WARNING|warning|aviso|TIME_WAIT|CLOSE_WAIT|SYN_SENT|SYN_RECV)\b/]
];

// quebra uma linha em pedaços [classe, texto] pelo primeiro padrão que acha, repetindo no resto
function pedacos(linha) {
  let melhor = null;
  for (const [classe, re] of PADROES) {
    const m = re.exec(linha);
    if (m && m[0] && (!melhor || m.index < melhor.m.index || (m.index === melhor.m.index && m[0].length > melhor.m[0].length))) melhor = { classe, m };
  }
  if (!melhor) return [[null, linha]];
  const { classe, m } = melhor, antes = linha.slice(0, m.index), depois = linha.slice(m.index + m[0].length);
  const lista = [];
  if (antes) lista.push(...pedacos(antes));
  lista.push([classe, m[0]]);
  if (depois) lista.push(...(classe === "t-titulo" || classe === "t-cab" ? [[null, depois]] : pedacos(depois)));
  return lista;
}

// texto -> lista de <span> coloridos (extraClasse vale para o texto sem cor própria, ex.: erros do programa)
function colorirTexto(texto, extraClasse) {
  texto = texto.replace(OUTRAS_ESCAPES, "");
  const nos = [];
  if (ANSI.test(texto)) {                       // o programa mandou as próprias cores
    ANSI.lastIndex = 0;
    let classe = "", pos = 0, m;
    const juntar = fim => { if (fim > pos) nos.push(criar("span", texto.slice(pos, fim), classe)); };
    while ((m = ANSI.exec(texto))) {
      juntar(m.index);
      pos = m.index + m[0].length;
      for (const c of (m[1] || "0").split(";")) {
        const n = Number(c);
        if (n === 0) classe = ""; else if (n === 1) classe = (classe + " a-negrito").trim();
        else if ((n >= 30 && n <= 37) || (n >= 90 && n <= 97)) classe = classe.replace(/a-\d+/g, "").trim() + " a-" + n;
      }
    }
    juntar(texto.length);
    return nos;
  }
  const linhas = texto.split("\n");
  linhas.forEach((linha, i) => {
    const fim = i < linhas.length - 1 ? "\n" : "";
    if (extraClasse) { nos.push(criar("span", linha + fim, extraClasse)); return; }
    for (const [classe, parte] of pedacos(linha)) nos.push(classe ? criar("span", parte, classe) : document.createTextNode(parte));
    if (fim) nos.push(document.createTextNode(fim));
  });
  return nos;
}

// ---------------------------------------------------------------- gráficos (sem biblioteca)

// gráfico de área em canvas: grade, valor máximo no canto e preenchimento suave
function desenharArea(canvas, valores, cor, formato) {
  const largura = canvas.clientWidth, altura = canvas.clientHeight || 150, c = canvas.getContext("2d");
  canvas.width = largura * devicePixelRatio; canvas.height = altura * devicePixelRatio;
  c.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);   // nítido em telas de alta densidade
  c.clearRect(0, 0, largura, altura);
  const maximo = Math.max(1, ...valores), topo = 18, base = altura - 4;
  c.strokeStyle = "rgba(160,178,210,.16)"; c.lineWidth = 1;
  for (let i = 0; i < 4; i++) { const y = topo + (base - topo) * i / 3; c.beginPath(); c.moveTo(0, y); c.lineTo(largura, y); c.stroke(); }
  c.fillStyle = "#7d8aa5"; c.font = "11px Inter, sans-serif";
  c.fillText("máx. " + (formato || numero)(maximo), 4, 11);
  if (valores.length < 2) return;
  const passo = largura / (valores.length - 1), y = v => base - (base - topo) * v / maximo;
  c.beginPath();
  valores.forEach((v, i) => c[i ? "lineTo" : "moveTo"](i * passo, y(v)));
  c.strokeStyle = cor; c.lineWidth = 2; c.lineJoin = "round"; c.stroke();
  c.lineTo(largura, base); c.lineTo(0, base); c.closePath();
  const g = c.createLinearGradient(0, topo, 0, base);
  g.addColorStop(0, cor + "55"); g.addColorStop(1, cor + "00");
  c.fillStyle = g; c.fill();
}

// cores das fatias (mesma ordem da legenda)
const CORES = ["#4cd2ff", "#2f8cff", "#a78bfa", "#4ade9b", "#ffcf6b", "#ff8f8f", "#f472b6", "#94a3b8"];

// rosca (donut) em SVG + legenda: mostra quantidade e proporção de cada item (máx. 7 + 'outros')
function rosca(id, itens, campo) {
  const alvo = $(id);
  if (!itens.length) { alvo.textContent = "Sem dados ainda."; return; }
  const soma = itens.reduce((t, i) => t + i.quantidade, 0) || 1;
  const fatias = itens.slice(0, 7).map(i => ({ nome: comNome(i[campo], i.nome), valor: i.quantidade }));
  const resto = soma - fatias.reduce((t, f) => t + f.valor, 0);
  if (resto > 0) fatias.push({ nome: "outros", valor: resto });
  const R = 52, perimetro = 2 * Math.PI * R, ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 130 130");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Proporção por " + campo);
  let acumulado = 0;
  const legenda = criar("div", undefined, "legenda");
  fatias.forEach((f, i) => {
    const arco = document.createElementNS(ns, "circle"), parte = f.valor / soma * perimetro;
    for (const [k, v] of [["cx", 65], ["cy", 65], ["r", R], ["stroke", CORES[i % CORES.length]],
                          ["stroke-dasharray", `${Math.max(0, parte - 1.5)} ${perimetro}`], ["stroke-dashoffset", -acumulado]])
      arco.setAttribute(k, v);
    svg.append(arco);
    acumulado += parte;
    const linha = criar("div"), cor = criar("i"), nome = criar("span", f.nome), qtd = criar("em", numero(f.valor)),
          pct = criar("b", (f.valor / soma * 100).toFixed(1).replace(".", ",") + "%");
    cor.style.background = CORES[i % CORES.length];
    nome.title = f.nome;
    if (campo === "protocolo" || campo === "servico") comDica(linha, f.nome);
    linha.append(cor, nome, qtd, pct);
    legenda.append(linha);
  });
  const caixa = criar("div", undefined, "rosca");
  caixa.append(svg, legenda);
  alvo.replaceChildren(caixa);
}

// lista de barras horizontais com a porcentagem de cada item (usada em origens e destinos)
function barras(id, itens, campo) {
  const maximo = Math.max(1, ...itens.map(i => i.quantidade)), soma = itens.reduce((t, i) => t + i.quantidade, 0) || 1;
  $(id).replaceChildren(...itens.map(item => {
    const caixa = criar("div", undefined, "barra"), topo = criar("div"), valor = criar("b", numero(item.quantidade));
    valor.append(criar("em", (item.quantidade / soma * 100).toFixed(1).replace(".", ",") + "%"));
    topo.append(criar("span", comNome(item[campo], item.nome)), valor);
    const trilho = criar("span", undefined, "trilho"), preenchido = criar("span");
    preenchido.style.width = (item.quantidade / maximo * 100) + "%";
    trilho.append(preenchido);
    caixa.append(topo, trilho);
    return caixa;
  }));
  if (!itens.length) $(id).textContent = "Sem dados ainda.";
}

// ---------------------------------------------------------------- botão Encerrar programa

// pede confirmação, desliga o servidor e mostra a tela de despedida
async function encerrarPrograma() {
  if (!confirm("Encerrar o Wyrmwatch?\n\nA captura em andamento será parada e os dados continuam salvos. Para usar de novo, execute o main.py outra vez.")) return;
  try { await api("/encerrar", { method: "POST" }); }
  catch (e) { alert("Não foi possível encerrar: " + e.message); return; }
  document.title = "Encerrado - Wyrmwatch";
  const aviso = criar("main");
  const cartao = criar("section", undefined, "encerrado");
  cartao.append(criar("h1", "Wyrmwatch encerrado"), criar("p", "A captura foi parada e os dados continuam salvos no banco. Já pode fechar esta aba. Para usar de novo, execute o main.py outra vez."));
  aviso.append(cartao);
  document.body.style.display = "block";
  document.body.replaceChildren(aviso);
}

// ---------------------------------------------------------------- menu lateral
// cada ícone é um desenho SVG simples (traços), para não depender de arquivos de imagem
const ICONES = {
  inicio: '<path d="M3 11l9-8 9 8"/><path d="M5 10v10h14V10"/><path d="M10 20v-6h4v6"/>',
  painel: '<path d="M4 20V10"/><path d="M10 20V4"/><path d="M16 20v-8"/><path d="M22 20H2"/>',
  terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3"/><path d="M13 15h4"/>',
  logs: '<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5"/><path d="M9 13h7M9 17h7"/>',
  ajuda: '<circle cx="12" cy="12" r="9"/><path d="M9 9a3 3 0 1 1 4 2.8c-1 .5-1 1.2-1 2.2"/><path d="M12 17v.01"/>',
  sobre: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6"/><path d="M12 7.5v.01"/>',
};

// desenha um ícone do conjunto acima
function icone(nome) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  s.innerHTML = ICONES[nome];   // texto fixo escrito acima, nunca vem de dados capturados
  return s;
}

const PAGINAS = [
  ["/", "Início", "inicio"],
  ["/painel", "Painel", "painel"],
  ["/terminal", "Terminal", "terminal"],
  ["/arquivos", "Logs", "logs"],
  ["/ajuda", "Ajuda", "ajuda"],
  ["/sobre", "Sobre", "sobre"]
];
const nav = document.querySelector("nav");
nav.setAttribute("aria-label", "Principal");
const marca = criar("a", undefined, "marca"), logo = criar("img");
marca.href = "/";
logo.src = "/img/logo.png?v=2";
logo.alt = "";
const nomeMarca = criar("span", "Wyrm");
nomeMarca.append(criar("b", "watch"));
marca.append(logo, nomeMarca);
nav.append(marca);
for (const [url, nome, ico] of PAGINAS) {
  const a = criar("a", undefined, "item" + (location.pathname === url ? " atual" : ""));
  a.href = url;
  if (location.pathname === url) a.setAttribute("aria-current", "page");
  a.append(icone(ico), criar("span", nome));
  nav.append(a);
}
const rodape = criar("div", undefined, "rodape");
const sair = criar("button", "Encerrar programa", "perigo");
sair.type = "button";
sair.title = "Para a captura e desliga o Wyrmwatch";
sair.onclick = encerrarPrograma;
rodape.append(criar("small", "Capture apenas redes e máquinas que você tem autorização para monitorar."), sair);
nav.append(rodape);

// Mapeamento de camadas (TCP/IP e OSI L2–L7) e lógica da página Ajuda/Wiki
const CAMADAS = {
  TCP:         { tcp: "Transporte",    osi: ["L4 Transporte"],                  classe: "tag-transporte" },
  UDP:         { tcp: "Transporte",    osi: ["L4 Transporte"],                  classe: "tag-transporte" },
  SCTP:        { tcp: "Transporte",    osi: ["L4 Transporte"],                  classe: "tag-transporte" },
  ICMP:        { tcp: "Internet",      osi: ["L3 Rede"],                        classe: "tag-internet" },
  ICMPv6:      { tcp: "Internet",      osi: ["L3 Rede"],                        classe: "tag-internet" },
  IGMP:        { tcp: "Internet",      osi: ["L3 Rede"],                        classe: "tag-internet" },
  GRE:         { tcp: "Internet",      osi: ["L3 Rede"],                        classe: "tag-internet" },
  ESP:         { tcp: "Internet",      osi: ["L3 Rede"],                        classe: "tag-internet" },
  AH:          { tcp: "Internet",      osi: ["L3 Rede"],                        classe: "tag-internet" },
  OSPF:        { tcp: "Internet",      osi: ["L3 Rede"],                        classe: "tag-internet" },
  PIM:         { tcp: "Internet",      osi: ["L3 Rede"],                        classe: "tag-internet" },
  VRRP:        { tcp: "Internet",      osi: ["L3 Rede"],                        classe: "tag-internet" },
  ARP:         { tcp: "Acesso à Rede", osi: ["L2 Enlace", "L3 Rede"],           classe: "tag-acesso" },
  LLDP:        { tcp: "Acesso à Rede", osi: ["L2 Enlace"],                      classe: "tag-acesso" },
  EAPOL:       { tcp: "Acesso à Rede", osi: ["L2 Enlace"],                      classe: "tag-acesso" },
  PPPoE:       { tcp: "Acesso à Rede", osi: ["L2 Enlace"],                      classe: "tag-acesso" },
  STP:         { tcp: "Acesso à Rede", osi: ["L2 Enlace"],                      classe: "tag-acesso" },
  L2TP:        { tcp: "Acesso à Rede", osi: ["L2 Enlace", "L3 Rede"],           classe: "tag-acesso" },
  DNS:         { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  HTTP:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  HTTPS:       { tcp: "Aplicação",     osi: ["L7 Aplicação", "L6 Apresentação"], classe: "tag-aplicacao" },
  QUIC:        { tcp: "Aplicação",     osi: ["L7 Aplicação", "L4 Transporte"],  classe: "tag-aplicacao" },
  DHCP:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  NTP:         { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  SSH:         { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  FTP:         { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  TFTP:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  Telnet:      { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  SMTP:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  POP3:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  IMAP:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  SNMP:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  LDAP:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  Kerberos:    { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  SMB:         { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  NetBIOS:     { tcp: "Aplicação",     osi: ["L7 Aplicação", "L5 Sessão"],      classe: "tag-aplicacao" },
  RDP:         { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  VNC:         { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  mDNS:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  LLMNR:       { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  SSDP:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  SIP:         { tcp: "Aplicação",     osi: ["L7 Aplicação", "L5 Sessão"],      classe: "tag-aplicacao" },
  STUN:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  MQTT:        { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  MySQL:       { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  PostgreSQL:  { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  MongoDB:     { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  Redis:       { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  BGP:         { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  Syslog:      { tcp: "Aplicação",     osi: ["L7 Aplicação"],                   classe: "tag-aplicacao" },
  OpenVPN:     { tcp: "Aplicação",     osi: ["L7 Aplicação", "L6 Apresentação"], classe: "tag-aplicacao" },
  WireGuard:   { tcp: "Aplicação",     osi: ["L7 Aplicação", "L6 Apresentação"], classe: "tag-aplicacao" },
  "IPsec-IKE": { tcp: "Aplicação",     osi: ["L7 Aplicação", "L6 Apresentação"], classe: "tag-aplicacao" },
  "DNS-TLS":   { tcp: "Aplicação",     osi: ["L7 Aplicação", "L6 Apresentação"], classe: "tag-aplicacao" }
};

if ($("busca-wiki")) {
  let protocolosWiki = [];
  let servicosWiki = [];

  function descricaoWiki(id, nome) {
    if (id === "wiki-servicos" && nome === "OUTRO")
      return "Serviço que o programa não identifica pela porta. Nas tabelas aparece como \"-\".";
    return DICAS[nome] || "Descrição ainda não disponível.";
  }

  function cartaoWiki(id, nome) {
    const card = criar("div", undefined, "card wiki-card");
    const info = CAMADAS[nome];

    const topo = criar("div", undefined, "wiki-topo");
    topo.append(criar("h2", nome));
    if (info) {
      const tagTcp = criar("span", info.tcp, "tag " + info.classe);
      topo.append(comDica(tagTcp, info.tcp));
    }

    card.append(topo, criar("p", descricaoWiki(id, nome), "nota wiki-texto"));

    if (info) {
      const rodape = criar("div", undefined, "wiki-rodape");
      const listaOsi = Array.isArray(info.osi) ? info.osi : [info.osi];
      for (const camadaOsi of listaOsi) {
        const tagOsi = criar("span", camadaOsi, "tag " + info.classe);
        rodape.append(comDica(tagOsi, camadaOsi));
      }
      card.append(rodape);
    }

    return card;
  }

  function filtrarWiki() {
    const busca = $("busca-wiki").value.trim().toLowerCase();

    for (const [id, lista] of [
      ["wiki-protocolos", protocolosWiki],
      ["wiki-servicos", servicosWiki]
    ]) {
      const resultados = lista.filter(nome => {
        const texto = nome + " " + descricaoWiki(id, nome);
        return texto.toLowerCase().includes(busca);
      });

      $(id).replaceChildren(...resultados.map(nome => cartaoWiki(id, nome)));

      if (!resultados.length) {
        $(id).append(criar("p", "Nenhum resultado encontrado.", "nota"));
      }
    }
  }

  async function carregarWiki() {
    try {
      const dados = await api("/protocolos");
      protocolosWiki = [...(dados.protocolos || []).filter(n => n !== "OUTRO"), "OUTRO"];
      servicosWiki = [...(dados.servicos || []), "OUTRO"];
      filtrarWiki();
    } catch (erro) {
      $("wiki-protocolos").textContent = "Não foi possível carregar os protocolos.";
      $("wiki-servicos").textContent = "Não foi possível carregar os serviços.";
    }
  }

  $("busca-wiki").addEventListener("input", filtrarWiki);
  carregarWiki();
}