"""
DNS passivo: em vez de perguntar a um servidor "quem é este IP?" (consulta reversa/PTR),
escuta as respostas DNS que já passam pela placa (UDP, origem na porta 53) e aprende
"o nome pedido -> IPs respondidos". É o nome que o programa realmente procurou
(ex.: www.exemplo.com.br), não o nome técnico que o provedor cadastrou para o IP.
Não gera nenhum tráfego novo e funciona mesmo quando o IP não tem registro PTR.

Este arquivo só lê bytes e devolve texto: não mexe no banco. Quem usa é a captura.py,
que grava o resultado com banco.Escritor.gravar_nomes.
"""
import socket
import struct

import resolvedor

PORTA_DNS = 53
TIPO_A, TIPO_CNAME, TIPO_AAAA = 1, 5, 28


def carga_udp(dados, enlace="Ether"):
    """
    Dado um quadro, devolve (porta de origem, porta de destino, conteúdo UDP) ou None
    se não for UDP sobre IPv4/IPv6 (sem fragmentos, sem cabeçalhos de extensão).
    """
    tipo, inicio = None, 0
    if enlace == "Ether" and len(dados) >= 14:
        tipo, inicio = struct.unpack_from("!H", dados, 12)[0], 14
        if tipo == 0x8100 and len(dados) >= 18:           # etiqueta VLAN
            tipo, inicio = struct.unpack_from("!H", dados, 16)[0], 18
    elif enlace == "Loopback" and len(dados) >= 4:
        tipo = 0x0800 if struct.unpack_from("=I", dados)[0] == 2 else 0x86DD
        inicio = 4
    elif enlace in ("IP", "IPv6") and dados:
        tipo = {4: 0x0800, 6: 0x86DD}.get(dados[0] >> 4)
    ip = dados[inicio:]
    if tipo == 0x0800 and len(ip) >= 28 and ip[9] == 17:
        if struct.unpack_from("!H", ip, 6)[0] & 0x1FFF:    # fragmento sem o cabeçalho UDP
            return None
        udp = (ip[0] & 0x0F) * 4
    elif tipo == 0x86DD and len(ip) >= 48 and ip[6] == 17:
        udp = 40
    else:
        return None
    if len(ip) < udp + 8:
        return None
    origem, destino = struct.unpack_from("!HH", ip, udp)
    return origem, destino, bytes(ip[udp + 8:])


def _nome(dados, posicao):
    """Lê um nome DNS (com compressão). Devolve (nome, posição seguinte). Levanta ValueError."""
    return resolvedor.ler_nome(dados, posicao)


def respostas(conteudo):
    """
    Lê uma resposta DNS e devolve {ip: nome perguntado}. Segue a cadeia de CNAME até
    o endereço (www.x.com -> cdn.y.net -> 1.2.3.4 vira 1.2.3.4 -> www.x.com).
    Devolve {} se o conteúdo não for uma resposta válida. Nunca levanta exceção.
    """
    try:
        if len(conteudo) < 12:
            return {}
        _, sinais, perguntas, quantas = struct.unpack_from("!4H", conteudo)
        if not sinais & 0x8000 or sinais & 0x000F or perguntas != 1:   # só respostas sem erro
            return {}
        pergunta, posicao = _nome(conteudo, 12)
        posicao += 4
        apelidos, enderecos = {}, []
        for _ in range(quantas):
            dono, posicao = _nome(conteudo, posicao)
            if posicao + 10 > len(conteudo):
                break
            tipo, _, _, tamanho = struct.unpack_from("!2HIH", conteudo, posicao)
            posicao += 10
            dado = conteudo[posicao:posicao + tamanho]
            if tipo == TIPO_CNAME:
                apelidos[_nome(conteudo, posicao)[0].lower()] = dono.lower()
            elif tipo == TIPO_A and tamanho == 4:
                enderecos.append((dono.lower(), socket.inet_ntop(socket.AF_INET, dado)))
            elif tipo == TIPO_AAAA and tamanho == 16:
                enderecos.append((dono.lower(), socket.inet_ntop(socket.AF_INET6, dado)))
            posicao += tamanho
        resultado = {}
        for dono, ip in enderecos:
            origem, saltos = dono, 0
            while origem in apelidos and saltos < 10:     # sobe até o nome que foi perguntado
                origem, saltos = apelidos[origem], saltos + 1
            if resolvedor.NOME_VALIDO.fullmatch(origem):
                resultado[ip] = origem
        return resultado
    except (ValueError, struct.error, OSError):
        return {}


def aprender(dados, enlace="Ether"):
    """Atalho: do quadro inteiro para {ip: nome}, só se for uma resposta DNS (UDP, origem 53)."""
    achado = carga_udp(dados, enlace)
    if achado is None or achado[0] != PORTA_DNS:
        return {}
    return respostas(achado[2])
