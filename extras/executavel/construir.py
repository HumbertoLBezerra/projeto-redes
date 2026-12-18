"""
Gera o executável do Wyrmwatch com o PyInstaller, para o sistema em que este script rodar.

    python extras/executavel/construir.py

O PyInstaller não gera para outro sistema: o .exe do Windows é feito no Windows e o
executável do Linux, no Linux. O resultado fica na pasta dist/, junto de um contatos.json
editável e (no Linux) de um atalho Wyrmwatch.desktop que abre o programa em um terminal.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

AQUI = Path(__file__).resolve().parent
PASTA = AQUI.parent.parent      # raiz do projeto (este arquivo fica em extras/executavel/)
NOME = "Wyrmwatch"
WINDOWS = os.name == "nt"


def comando_pyinstaller():
    """Monta a linha de comando do PyInstaller para este sistema."""
    separador = ";" if WINDOWS else ":"
    comando = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--console",
               "--name", NOME,
               "--add-data", f"{PASTA / 'static'}{separador}static",       # páginas, imagens e contatos
               "--collect-submodules", "uvicorn",                          # carregados por nome, o PyInstaller não os vê
               "--collect-submodules", "scapy"]
    if (AQUI / "icone.ico").exists():
        comando += ["--icon", str(AQUI / "icone.ico")]
    if WINDOWS:
        comando += ["--uac-admin"]            # pede administrador ao abrir: o Npcap exige para capturar
    return comando + [str(PASTA / "main.py")]


def escrever_atalho_linux(destino):
    """Cria o Wyrmwatch.desktop, que abre o executável dentro de um terminal."""
    atalho = destino / f"{NOME}.desktop"
    atalho.write_text(
        "[Desktop Entry]\nType=Application\nName=Wyrmwatch\n"
        "Comment=Monitor de tráfego de rede\n"
        f"Exec={destino / NOME}\nPath={destino}\nIcon={PASTA / 'static' / 'img' / 'logo.png'}\n"
        "Terminal=true\nCategories=Network;\n", encoding="utf-8")
    atalho.chmod(0o755)
    return atalho


def main():
    """Confere o PyInstaller, gera o executável e copia os arquivos que acompanham."""
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        sys.exit("PyInstaller não está instalado. Rode: pip install -r extras/executavel/requirements-build.txt")

    print("Gerando o executável (pode levar alguns minutos)...")
    if subprocess.run(comando_pyinstaller(), cwd=PASTA).returncode != 0:
        sys.exit("O PyInstaller falhou. Leia as mensagens acima.")

    dist = PASTA / "dist"
    shutil.copy(PASTA / "static" / "contatos.json", dist / "contatos.json")
    executavel = dist / (NOME + (".exe" if WINDOWS else ""))
    if not WINDOWS:
        escrever_atalho_linux(dist)
    print(f"\nPronto: {executavel}")
    print("Os arquivos (trafego.db e a pasta logs) são criados ao lado do executável. Execute dentro de uma pasta!")
    print("Edite dist/contatos.json para mudar a página Sobre sem gerar de novo.")


if __name__ == "__main__":
    main()
