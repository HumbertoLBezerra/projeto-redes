## Como rodar

### Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
sudo .venv/bin/python main.py
```
A captura precisa de root. Se você rodar sem `sudo`, o programa pergunta se pode reiniciar com `sudo`.

### Windows
1. Instale o Python e o [Npcap](https://npcap.com).
2. Abra o Prompt de Comando como administrador, na pasta do projeto, e rode:
```bat
python -m venv .venv
.venv\Scripts\activate.ps1
pip install -r requirements.txt
python main.py
```
Se preferir o PowerShell e ele bloquear o `Activate.ps1`, libere a execução de scripts uma vez com
`Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`.

## Onde o painel fica hospedado
Ao iniciar, o programa pergunta em qual IP hospedar o painel. A porta é sempre a 8000.

| Resposta | Quem acessa | Senha |
|---|---|---|
| Enter (em branco) | só a própria máquina, em `http://127.0.0.1:8000` | não |
| IP da máquina, como `192.168.0.10` | computadores da rede | sim |
| `0.0.0.0` | todos os IPs da máquina | sim |

Quando há senha, você digita uma ao iniciar (ou deixa em branco e o programa gera uma). No navegador, o nome de usuário pode ser qualquer um.

Para iniciar sem perguntas: `python main.py --ip 127.0.0.1 --sem-navegador`. A senha também pode vir da variável de ambiente `WYRMWATCH_SENHA`.

A conexão é HTTP, sem criptografia. Para acessar pela internet, use um túnel: `ssh -L 8000:127.0.0.1:8000 usuario@servidor`.

## Páginas
| Página | Para que serve |
|---|---|
| Início | resumo e instruções |
| Painel | inicia e para a captura; filtros por protocolo e por serviço; totais da captura e do banco; últimos registros |
| Terminal | executa comandos do sistema com a saída em tempo real |
| Logs | consulta dos registros (busca, filtros, páginas), geração e download de logs, e apagar dados |
| Sobre | instituição, equipe, contatos e repositório |

A página Sobre é montada a partir de `static/contatos.json` (instituição, logo em `static/img/ifrn.png`, pessoas, fotos e links). O próprio arquivo explica como adicionar ou remover blocos. Um `contatos.json` na mesma pasta do executável tem prioridade sobre o embutido.

O botão **Encerrar programa**, no menu de todas as páginas, pede confirmação, para a captura em andamento e fecha o Wyrmwatch. Os dados continuam salvos. Ctrl+C no terminal faz o mesmo.

### Terminal de comandos
Os comandos rodam no computador onde o Wyrmwatch está, com as permissões dele. Por padrão o terminal só funciona no localhost. Para usá-lo de outra máquina da rede, inicie com `--terminal-remoto` (a senha continua obrigatória). `--sem-terminal` desliga o recurso. Programas que ficam esperando digitação não funcionam, porque o comando não recebe teclado.

## Protocolos e serviços
- **Protocolos**, lidos do pacote: TCP, UDP, ICMP, ARP, ICMPv6, IGMP, GRE, ESP, AH, SCTP, OSPF, PIM, VRRP, L2TP, LLDP, EAPOL, PPPoE, STP e OUTRO.
- **Serviços**, deduzidos pela porta: DNS, HTTP, HTTPS, QUIC, DHCP, NTP, SSH, FTP, TFTP, Telnet, SMTP, POP3, IMAP, SNMP, LDAP, Kerberos, SMB, NetBIOS, RDP, VNC, mDNS, LLMNR, SSDP, SIP, STUN, MQTT, MySQL, PostgreSQL, MongoDB, Redis, BGP, Syslog, OpenVPN, WireGuard, IPsec-IKE e DNS-TLS.

Os dois podem ser usados como filtro, na captura e nos registros. No Painel e nos Logs dá para marcar vários de uma vez: o Painel mostra todos os que o programa reconhece, e os Logs só os que já foram capturados.

## Nomes DNS
O programa mostra um nome ao lado de cada IP. Ele tenta duas fontes:

1. As respostas DNS que passam pela placa (UDP, porta 53). Assim aprende o nome que foi realmente pedido, como `www.exemplo.com.br`, sem gerar tráfego. Esses nomes têm prioridade.
2. Uma consulta reversa, usada como reserva. Os IPs públicos capturados são enviados ao Cloudflare (`1.1.1.1`, o padrão) ou ao Google (`8.8.8.8`). Dá para trocar o servidor ou desligar essa consulta no Painel.

O nome fica salvo no banco e vale para todos os registros do mesmo IP. A cada nova captura, os nomes salvos são conferidos de novo. A consulta reversa mostra o dono do endereço, não necessariamente o site visitado, e muitos IPs não têm nome.

O log exportado é um arquivo HTML, que abre em qualquer navegador (com busca, filtros, ordenação e páginas) sem precisar do Wyrmwatch. Na página Logs, marque **Incluir nomes DNS** para mostrar `nome (ip)` em cada linha.

Se a exportação tiver mais de 1 milhão de registros, o arquivo sai em texto (`.log`), porque o HTML ficaria grande demais para o navegador. Para pedir texto sempre, use `/export?formato=log`.

## Cópias idênticas
O Painel mostra quantas vezes o mesmo pacote foi lido duas vezes com menos de 200 µs de diferença. Por padrão só conta; a opção **Descartar** não grava as cópias.

## Quadros sem IP
O ARP mostra o IP de quem pergunta e o do alvo. LLDP, STP, EAPOL e PPPoE mostram os endereços MAC.

## Executáveis (Linux e Windows)
`python extras/executavel/construir.py` gera o executável do sistema em que for rodado (o PyInstaller não gera para outro sistema). Antes, instale `pip install -r extras/executavel/requirements-build.txt`. Para gerar os dois de uma vez, use o fluxo `.github/workflows/executaveis.yml`, que tem um job em Linux e outro em Windows. O ícone vem de `extras/executavel/icone.ico`.

O executável abre um terminal e o navegador no endereço do painel, e encerra ao fechar o terminal ou ao digitar `sair`.

## Dados
Ficam no arquivo `trafego.db`, na pasta do projeto (ou na do executável), até serem apagados pela página Logs.

O banco agrupa os pacotes por conversa. Pacotes com mesma origem, destino, protocolo e portas viram uma única linha, com horário de início e de fim, quantidade de pacotes e total de bytes. Uma conversa parada por mais de 10 segundos, ou que dura mais de 60 segundos, começa uma nova linha. O conteúdo dos pacotes não é guardado.

### Espaço para capturas longas
Cada linha ocupa cerca de 70 bytes. O tamanho do banco depende de quantas linhas novas surgem por segundo, ou seja, de quantas conversas diferentes passam pela rede, e não da quantidade de pacotes. Um download grande, por exemplo, é só uma linha por minuto. Estimativa feita com testes sintéticos:

| Linhas novas por segundo | Por hora | Por dia |
|---|---|---|
| 10 | 2,5 MB | 60 MB |
| 100 | 25 MB | 0,6 GB |
| 1.000 | 250 MB | 6 GB |

O painel vem com limite de 500 MB. Para capturar por dias, aumente o limite ou use `0` (sem limite) e acompanhe o espaço em disco.

## Pasta extras
O que não faz parte do aplicativo fica em `extras/`:
- `extras/executavel/`: `construir.py` (gera o executável), `requirements-build.txt` e `icone.ico`.
- `extras/testes/`: `teste_perda.py`, o teste de perda.

O fluxo `.github/workflows/executaveis.yml` precisa ficar na raiz, porque o GitHub só lê esse caminho.

### Teste de perda (Linux)
```bash
sudo .venv/bin/python extras/testes/teste_perda.py
```
