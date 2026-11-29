import os
import pandas as pd                                    # Escrita dos logs em CSV
from threading import Lock
import psutil 
import time

import contexto

#=============================================
# Arquivo python com as funções responsáveis por escrever as informações dos logs de requisições e redes nos csv's correspondentes

LOGS_DIR = "./logs" # Diretório onde os CSVs de log são gravados

# Log de requisições: o que o atacante pediu e o que a LLM respondeu
LOGS_CSV_PATH = os.path.join(LOGS_DIR, "requisicao.csv")
COLUNAS_REQUISICAO = ["timestamp", "IP", "metodo", "path", "user_agent", "prompt", "latencia_llm_ms", "status_llm", "resposta_engodo"]

#=============================================
# PARÂMETRO DE REDE MEDIDOS:
# latencia_ms: latência total para a geração de uma resposta da requisição do atacante
# bytes_requisicao: quantos bytes foram usados na requisição da página pelo atacante
# bytes_resposta: quantos bytes foram usados para gerar a resposta à requisição do atacante
# cpu_pct: porcentagem de uso da cpu do servidor para responder as requisições atuais (mais interessante quando tivermos a llm funcionando)
# ram_mb: quantidade de RAM física utilizada pelo sistema em megabytes
LOGS_REDE_PATH = os.path.join(LOGS_DIR, "redes.csv")
COLUNAS_REDE = ["src_IP", "latencia_ms", "bytes_requisicao", "bytes_resposta", "cpu_pct", "ram_mb", "qnt_threads", "status_conexao"]

csv_lock = Lock()  # Evita conflito de escrita entre threads simultâneas


# Garante que a pasta de logs exista e cria os CSVs (só com cabeçalho) na primeira execução
def cria_logs() -> None:
    os.makedirs(LOGS_DIR, exist_ok=True)
    if not os.path.exists(LOGS_CSV_PATH):
        pd.DataFrame(columns=COLUNAS_REQUISICAO).to_csv(LOGS_CSV_PATH, index=False)
    if not os.path.exists(LOGS_REDE_PATH):
        pd.DataFrame(columns=COLUNAS_REDE).to_csv(LOGS_REDE_PATH, index=False)

def salvar_csv(registro: dict, COLUNAS, CSV_PATH) -> None:
    """Acrescenta um registro ao CSV de logs (thread-safe). Campos ausentes ficam vazios."""
    # reindex garante a mesma ordem de colunas do cabeçalho (e preenche faltantes com vazio)
    linha = pd.DataFrame([registro]).reindex(columns=COLUNAS)
    with csv_lock:  # só uma thread escreve no arquivo por vez
        linha.to_csv(CSV_PATH, mode="a", header=False, index=False)

def escreve_csv_rede(cliente, headers_str, body_str, html, qnt_threads):
    """Calcula as métricas de rede/sistema da requisição e grava em logs/redes.csv.

    `inicio` é o instante (perf_counter) em que o atendimento começou;
    `html` são os bytes da resposta enviada ao cliente.
    """

    latencia_ms = round((time.perf_counter() - cliente.inicio) * 1000, 2)       # tempo total de atendimento
    cpu_pct = psutil.cpu_percent(interval=None)                         # % de CPU desde a última chamada
    ram_mb = round(psutil.virtual_memory().used / (1024 * 1024), 1)     # RAM usada pelo sistema (MB)

    # Obs.: len() de str conta caracteres; é uma aproximação dos bytes recebidos
    bytes_requisicao = len(headers_str) + len(body_str)
    bytes_resp = len(html)

    salvar_csv({
        "src_IP": cliente.ip_cliente,
        "latencia_ms": latencia_ms,
        "bytes_requisicao": bytes_requisicao,
        "bytes_resposta": bytes_resp,
        "cpu_pct": cpu_pct,
        "ram_mb": ram_mb,
        "qnt_threads": qnt_threads,
        "status_conexao": cliente.status_conexao,
    }, COLUNAS_REDE, LOGS_REDE_PATH)

def escreve_csv_req(data_hora, cliente, metodo, path, user_agent, prompt, latencia_llm_ms, status_llm, resposta_engodo):
    """Grava em logs/requisicao.csv os dados da requisição do atacante (e da LLM, se houver)."""

    salvar_csv({
        "timestamp": data_hora,
        "IP": cliente.ip_cliente,
        "metodo": metodo,
        "path": path,
        "user_agent": user_agent,
        "prompt": prompt,
        "latencia_llm_ms": latencia_llm_ms,
        "status_llm": status_llm,
        "resposta_engodo": resposta_engodo
    }, COLUNAS_REQUISICAO, LOGS_CSV_PATH)