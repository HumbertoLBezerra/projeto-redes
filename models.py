"""
Formato dos dados que a API devolve (usado pelo servidor.py para validar as respostas).
Não tem lógica: só descreve os campos.
"""
from pydantic import BaseModel


class Pacote(BaseModel):
    """Um registro de pacote como a API entrega."""
    id: int
    momento: float
    momento_us: int
    fim_us: int
    agrupado: bool
    origem: str | None
    destino: str | None
    nome_origem: str | None
    nome_destino: str | None
    protocolo: str
    servico: str
    porta_origem: int | None
    porta_destino: int | None
    pacotes: int
    tamanho: int
    resumo: str


class ProtocoloEstatistica(BaseModel):
    """Quantidade de pacotes de um protocolo."""
    protocolo: str
    quantidade: int


class ServicoEstatistica(BaseModel):
    """Quantidade de pacotes de um serviço."""
    servico: str
    quantidade: int


class OrigemEstatistica(BaseModel):
    """Uma origem muito frequente (IP, nome e quantidade)."""
    origem: str
    nome: str | None
    quantidade: int


class DestinoEstatistica(BaseModel):
    """Um destino muito frequente (IP, nome e quantidade)."""
    destino: str
    nome: str | None
    quantidade: int


class Resumo(BaseModel):
    """Totais de um período: pacotes, bytes, protocolos, serviços e principais IPs."""
    total_pacotes: int
    volume_bytes: int
    protocolos: list[ProtocoloEstatistica]
    servicos: list[ServicoEstatistica]
    principais_origens: list[OrigemEstatistica]
    principais_destinos: list[DestinoEstatistica]


class Captura(Resumo):
    """Resumo da captura atual (ou da última), com início e fim."""
    inicio_us: int
    fim_us: int | None


class Estatisticas(Resumo):
    """Resposta de /statistics: totais do banco e da captura."""
    captura: Captura | None
