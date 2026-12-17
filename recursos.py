"""
Onde ficam os arquivos do programa.

- PASTA_RECURSOS: páginas, imagens e contatos que vêm junto do programa (somente leitura).
- PASTA_DADOS: o banco (trafego.db) e os logs, que precisam sobreviver entre execuções.

Rodando pelo Python, as duas são a pasta do projeto. Dentro do executável gerado pelo
PyInstaller, os recursos ficam numa pasta temporária (apagada ao sair) e os dados ficam
ao lado do executável. A variável de ambiente WYRMWATCH_DADOS troca a pasta de dados.

Como se liga ao resto: banco.py, servidor.py e extras/executavel/construir.py perguntam aqui onde estão as
pastas, em vez de montar caminhos por conta própria.
"""
import os
import sys
from pathlib import Path

EMPACOTADO = bool(getattr(sys, "frozen", False))      # True dentro do executável do PyInstaller

_codigo = Path(__file__).resolve().parent
PASTA_RECURSOS = Path(getattr(sys, "_MEIPASS", _codigo))
PASTA_DADOS = Path(os.environ.get("WYRMWATCH_DADOS") or
                   (Path(sys.executable).resolve().parent if EMPACOTADO else _codigo))
