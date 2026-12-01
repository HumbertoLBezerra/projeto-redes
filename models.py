from pydantic import BaseModel


class Pacote(BaseModel):
    id: int
    momento: float
    origem: str | None
    destino: str | None
    protocolo: str | None
    tamanho: int | None
    resumo: str | None


class ProtocoloEstatistica(BaseModel):
    protocolo: str | None
    quantidade: int


class OrigemEstatistica(BaseModel):
    origem: str
    quantidade: int


class DestinoEstatistica(BaseModel):
    destino: str
    quantidade: int


class Estatisticas(BaseModel):
    total_pacotes: int
    volume_bytes: int
    protocolos: list[ProtocoloEstatistica]
    principais_origens: list[OrigemEstatistica]
    principais_destinos: list[DestinoEstatistica]