"""
Protocolos reconhecidos.
- PROTOCOLOS: vêm do próprio cabeçalho do pacote e são gravados no banco.
- SERVIÇOS: deduzidos da porta (TCP/UDP), por isso não ocupam espaço no banco.
  É uma indicação: um programa pode usar uma porta fora do padrão.

Como se liga ao resto: captura.py usa as tabelas daqui para classificar cada pacote;
banco.py guarda só o código do protocolo (posição na lista) e deduz o serviço pela porta quando
precisa mostrar; servidor.py devolve as duas listas para as páginas montarem os filtros.
"""

# a posição na lista é o código gravado no banco; só acrescente no final
PROTOCOLOS = ["OUTRO", "TCP", "UDP", "ICMP", "ARP", "ICMPv6", "IGMP", "GRE", "ESP", "AH",
              "SCTP", "OSPF", "PIM", "VRRP", "L2TP", "LLDP", "EAPOL", "PPPoE", "STP"]
CODIGO = {nome: i for i, nome in enumerate(PROTOCOLOS)}
OUTRO, TCP, UDP, ICMP, ARP = range(5)
SCTP = CODIGO["SCTP"]
COM_PORTAS = (TCP, UDP, SCTP)

# campo "protocolo" do IPv4 / "próximo cabeçalho" do IPv6
NUMEROS_IP = {1: ICMP, 2: CODIGO["IGMP"], 6: TCP, 17: UDP, 47: CODIGO["GRE"], 50: CODIGO["ESP"],
              51: CODIGO["AH"], 58: CODIGO["ICMPv6"], 89: CODIGO["OSPF"], 103: CODIGO["PIM"],
              112: CODIGO["VRRP"], 115: CODIGO["L2TP"], 132: SCTP}

# campo "tipo" do Ethernet, para quadros que não são IP
TIPOS_ETHERNET = {0x0806: ARP, 0x88CC: CODIGO["LLDP"], 0x888E: CODIGO["EAPOL"],
                  0x8863: CODIGO["PPPoE"], 0x8864: CODIGO["PPPoE"]}

_SERVICOS = [
    ("DNS", {TCP: [53], UDP: [53]}),
    ("HTTP", {TCP: [80, 8080]}),
    ("HTTPS", {TCP: [443, 8443]}),
    ("QUIC", {UDP: [443]}),
    ("DHCP", {UDP: [67, 68, 546, 547]}),
    ("NTP", {UDP: [123]}),
    ("SSH", {TCP: [22]}),
    ("FTP", {TCP: [20, 21]}),
    ("TFTP", {UDP: [69]}),
    ("Telnet", {TCP: [23]}),
    ("SMTP", {TCP: [25, 465, 587]}),
    ("POP3", {TCP: [110, 995]}),
    ("IMAP", {TCP: [143, 993]}),
    ("SNMP", {UDP: [161, 162]}),
    ("LDAP", {TCP: [389, 636], UDP: [389]}),
    ("Kerberos", {TCP: [88], UDP: [88]}),
    ("SMB", {TCP: [139, 445]}),
    ("NetBIOS", {UDP: [137, 138]}),
    ("RDP", {TCP: [3389], UDP: [3389]}),
    ("VNC", {TCP: [5900]}),
    ("mDNS", {UDP: [5353]}),
    ("LLMNR", {UDP: [5355]}),
    ("SSDP", {UDP: [1900]}),
    ("SIP", {TCP: [5060, 5061], UDP: [5060, 5061]}),
    ("STUN", {UDP: [3478, 19302]}),
    ("MQTT", {TCP: [1883, 8883]}),
    ("MySQL", {TCP: [3306]}),
    ("PostgreSQL", {TCP: [5432]}),
    ("MongoDB", {TCP: [27017]}),
    ("Redis", {TCP: [6379]}),
    ("BGP", {TCP: [179]}),
    ("Syslog", {TCP: [514], UDP: [514]}),
    ("OpenVPN", {TCP: [1194], UDP: [1194]}),
    ("WireGuard", {UDP: [51820]}),
    ("IPsec-IKE", {UDP: [500, 4500]}),
    ("DNS-TLS", {TCP: [853]}),
]

SERVICOS = [""] + [nome for nome, _ in _SERVICOS]     # 0 = nenhum
CODIGO_SERVICO = {nome: i for i, nome in enumerate(SERVICOS) if nome}
PORTAS_DE_SERVICO = {(protocolo, porta): codigo
                     for codigo, (_, portas) in enumerate(_SERVICOS, 1)
                     for protocolo, lista in portas.items() for porta in lista}


def servico(protocolo, porta_origem, porta_destino):
    """Código do serviço (0 se nenhum). Olha primeiro o destino, depois a origem."""
    return (PORTAS_DE_SERVICO.get((protocolo, porta_destino))
            or PORTAS_DE_SERVICO.get((protocolo, porta_origem)) or 0)


def interpretar_filtros(nomes):
    """"TCP,HTTPS" (ou lista) -> ({códigos de protocolo}, {códigos de serviço}). Levanta ValueError."""
    if isinstance(nomes, str):
        nomes = nomes.split(",")
    protocolos, servicos = set(), set()
    for nome in (n.strip() for n in nomes):
        p, s = interpretar_filtro(nome)
        if p is not None:
            protocolos.add(p)
        if s is not None:
            servicos.add(s)
    return protocolos, servicos


def interpretar_filtro(nome):
    """"TCP" ou "HTTPS" -> (código do protocolo, código do serviço). Levanta ValueError."""
    if not nome:
        return None, None
    if nome in CODIGO:
        return CODIGO[nome], None
    if nome in CODIGO_SERVICO:
        return None, CODIGO_SERVICO[nome]
    raise ValueError("Protocolo inválido")
