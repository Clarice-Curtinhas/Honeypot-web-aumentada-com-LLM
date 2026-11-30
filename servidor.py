"""
Honeypot web aumentado com LLM.

Servidor HTTP implementado "na mão" sobre sockets TCP. Ele simula um site
(com páginas falsas de WordPress) para atrair atacantes e:
  - serve páginas estáticas de engodo (index e páginas wp-*.php);
  - expõe um endpoint POST /api/perguntar que repassa o prompt do atacante
    a uma LLM, devolvendo uma resposta "engodo" gerada dinamicamente;
  - registra tudo em dois CSVs: um com dados da requisição (logs/requisicao.csv)
    e outro com métricas de rede/sistema (logs/redes.csv).

Cada cliente é atendido em uma thread própria; as chamadas à LLM rodam em um
pool de threads separado para não travar o atendimento dos demais clientes.
"""
#=============================================
# Arquivo python com as funções principais do servidor e de tratamento das informações do atacante

from socket import *                                   # API de sockets (socket, AF_INET, SOCK_STREAM, ...)
from threading import Thread, Lock, Semaphore, active_count
from concurrent.futures import ThreadPoolExecutor      # Pool de threads para as chamadas à LLM
from datetime import datetime
import json
import re
import time
import psutil                                          # Métricas de CPU/RAM do sistema
import random

import contexto
import escreve_logs as e_logs
import resposta

#=============================================
# Variáveis globais importantes

HOST = '127.0.0.1' # Endereço de IP do servidor (localhost)
PORTA = 6789 # Porta onde o servidor vai escutar
MAX_CLIENTS = 20 # Número máximo de clientes

MAX_LLM = 2 # limite de chamadas simultâneas à LLM
llm_executor = ThreadPoolExecutor(max_workers=MAX_LLM) # Criação de um conjunto de threads que faz as requisições de llm separadamente (objetivo: não travar as respostas para outros usuários)
conexoes_semaforo = Semaphore(MAX_CLIENTS) # Cria um semáforo para as threads

#=============================================
# [SEGURANÇA] Limites de leitura da requisição HTTP
# Sem esses limites, um atacante pode esgotar a memória (cabeçalhos/corpo gigantes)
# ou prender uma thread indefinidamente enviando dados muito devagar (Slowloris).
MAX_HEADER_BYTES = 8 * 1024     # 8 KB: tamanho máximo dos cabeçalhos (valor próximo ao padrão do Apache/Nginx)
MAX_BODY_BYTES = 64 * 1024      # 64 KB: tamanho máximo do corpo (suficiente para um prompt)
PRAZO_REQUISICAO_S = 10.0       # Tempo TOTAL (s) para o cliente enviar a requisição inteira (anti-Slowloris)

# [SEGURANÇA] Traduz cada status de erro de leitura na resposta HTTP padrão correspondente.
# Responder com um código HTTP real (em vez de só fechar a conexão) deixa o honeypot
# com cara de servidor de verdade para o atacante.
RESPOSTAS_ERRO_LEITURA = {
    "headers_grandes":         "431 Request Header Fields Too Large",
    "corpo_grande":            "413 Content Too Large",
    "content_length_invalido": "400 Bad Request",
    "timeout_leitura":         "408 Request Timeout",
}

def ler_requisicao_completa(cliente, prazo_total: float = PRAZO_REQUISICAO_S) -> tuple[str, str]:
    """Lê cabeçalhos HTTP até \\r\\n\\r\\n e depois lê o corpo conforme Content-Length.

    Retorna (headers, corpo, status_leitura), onde status_leitura é "ok" ou
    uma descrição do erro ocorrido.

    [SEGURANÇA] A leitura é protegida contra:
      - cabeçalhos gigantes (limite MAX_HEADER_BYTES -> status "headers_grandes");
      - Content-Length inválido ou negativo ("content_length_invalido");
      - corpo gigante (limite MAX_BODY_BYTES -> "corpo_grande");
      - Slowloris: o cliente tem um prazo TOTAL (prazo_total) para enviar a
        requisição inteira, e não um timeout que reinicia a cada recv.
    """
    # [SEGURANÇA][Anti-Slowloris] Instante-limite para a requisição inteira.
    # Antes, o timeout era aplicado a cada recv: um atacante que enviasse 1 byte
    # a cada 9 s nunca estourava o timeout de 10 s e prendia a thread para sempre.
    # time.monotonic() é usado porque não muda se o relógio do sistema for ajustado.
    limite = time.monotonic() + prazo_total
    buffer = b""

    def receber() -> bytes:
        """[SEGURANÇA][Anti-Slowloris] recv que só pode esperar o tempo que ainda resta do prazo total."""
        restante = limite - time.monotonic()
        if restante <= 0:
            raise TimeoutError          # prazo total esgotado -> tratado como "timeout_leitura"
        cliente.conn.settimeout(restante)       # cada recv espera no máximo o que sobrou do prazo
        return cliente.conn.recv(4096)

    try:
        # 1) Lê do socket até encontrar o fim dos cabeçalhos (linha em branco)
        while b"\r\n\r\n" not in buffer:
            # [SEGURANÇA] Limite de tamanho dos cabeçalhos: sem ele, o buffer crescia
            # sem parar e um atacante podia esgotar a RAM do servidor.
            if len(buffer) > MAX_HEADER_BYTES:
                cliente.altera_status("headers_grandes")
                return "", ""
            chunk = receber()
            if not chunk:
                # [CORREÇÃO] Antes era `return "", ""` (2 valores), mas quem chama espera 3.
                # Isso gerava ValueError e matava a thread sem registrar a conexão no log.
                # Diferencia quem conectou e não mandou nada (ex.: port scan) de quem parou no meio.
                cliente.altera_status(("fechou_antes" if buffer else "conexao_vazia"))
                return "", ""
            buffer += chunk

        # Separa cabeçalhos do início do corpo (que pode já ter vindo junto)
        header_bytes, body_bytes = buffer.split(b"\r\n\r\n", 1)

        # [SEGURANÇA] Confere de novo o tamanho: o último recv pode ter trazido o fim dos
        # cabeçalhos junto com bytes que ultrapassam o limite.
        if len(header_bytes) > MAX_HEADER_BYTES:
            cliente.altera_status("headers_grandes")
            return "", ""

        headers_str = header_bytes.decode("utf-8", errors="ignore")

        # 2) Procura o Content-Length para saber quantos bytes de corpo esperar
        content_length = 0
        for linha in headers_str.split("\r\n")[1:]:   # [1:] pula a linha de requisição (GET / HTTP/1.1)
            if linha.lower().startswith("content-length:"):
                valor = linha.split(":", 1)[1].strip()
                # [SEGURANÇA] Valida o Content-Length antes de converter. Antes, int("abc")
                # lançava ValueError não tratado (a thread morria) e valores negativos eram aceitos.
                # isdigit() rejeita de uma vez "abc", "-5", "1.5" e "" (vazio).
                if not valor.isdigit():
                    cliente.altera_status("content_length_invalido")
                    return headers_str, ""
                content_length = int(valor)
                break

        # [SEGURANÇA] Limite de tamanho do corpo: impede que um Content-Length enorme
        # (ex.: 99999999999) faça o servidor esperar/acumular dados indefinidamente.
        if content_length > MAX_BODY_BYTES:
            cliente.altera_status("corpo_grande")
            return headers_str, ""

        # 3) Continua lendo até receber o corpo completo
        while len(body_bytes) < content_length:
            chunk = receber()           # [SEGURANÇA] também respeita o prazo total (anti-Slowloris)
            if not chunk:
                # [CORREÇÃO] Antes o laço só parava e a requisição seguia como "ok" com o corpo
                # pela metade; agora o corpo incompleto é sinalizado e registrado no log.
                cliente.altera_status("corpo_incompleto")
                return headers_str, ""
            body_bytes += chunk

        # [SEGURANÇA] Descarta bytes além do Content-Length declarado
        cliente.altera_status("ok")
        return headers_str, body_bytes[:content_length].decode("utf-8", errors="ignore")

    except TimeoutError:
        # Cliente conectou mas não enviou dados a tempo
        cliente.altera_status("timeout_leitura")
        return "", ""

    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
        # Cliente derrubou a conexão no meio da leitura
        cliente.altera_status("conexao_resetada")
        return "", ""
    except OSError as erro:
        # Qualquer outro erro de socket
        cliente.altera_status(f"erro_socket:{erro.errno}")
        return "", ""

def montar_resposta(cliente, headers_str: str, body_str: str, qnt_threads: int):
    """Roteia a requisição HTTP, registra os logs e devolve a resposta em bytes."""

    # A primeira chamada com interval=None só "zera" a medição de CPU;
    # a leitura real acontece depois, em escreve_csv_rede
    psutil.cpu_percent(interval=None)

    # Linha de requisição: "METODO CAMINHO HTTP/1.1"
    linhas = headers_str.split("\r\n")
    partes = linhas[0].split()
    if len(partes) < 2:
        return resposta.formatar_resposta_http("400 Bad Request", "text/plain", b"Bad Request")

    metodo, caminho = partes[0], partes[1]

    # Extrai User-Agent dos cabeçalhos HTTP
    user_agent = "desconhecido"
    for linha in linhas[1:]:
        if linha.lower().startswith("user-agent:"):
            user_agent = linha.split(":", 1)[1].strip()
            break

    if metodo == "GET":
        cliente.classifica_ataque(metodo, caminho, user_agent, "")
        ctx = contexto.obter_contexto(cliente.ip_cliente, cliente.tipo_ataque)

    # Rota 1: Página inicial (templates/index.html)
    if metodo == "GET" and caminho == "/":
        try:
            # CSS e JS são embutidos no HTML (não existe rota /static/)
            html = resposta.renderizar_template("index.html")

            data_hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            # Acesso sem prompt: campos da LLM ficam vazios no log
            e_logs.escreve_csv_req(data_hora, cliente, metodo, caminho, user_agent, None, None, None, None)
            e_logs.escreve_csv_rede(cliente, headers_str, body_str, html.encode("utf-8"), qnt_threads)

            return resposta.formatar_resposta_http("200 OK", "text/html; charset=utf-8", html.encode("utf-8"))
        except FileNotFoundError:
            return resposta.formatar_resposta_http("404 Not Found", "text/plain", b"index.html nao encontrado")

    # Rota 2: Página estatica (templates)
    # Ex.: GET /wp-login.php -> serve templates/login.html
    if metodo == "GET" and (caminho[1:] in resposta.pages_wordpress):
            # "wp-login.php" -> split("-")[1] = "login.php" -> split(".")[0] = "login"
            page_name = caminho[1:].split("-")[1].split(".")[0]
            try:
                # CSS e JS são embutidos no HTML (não existe rota /static/)
                html = resposta.renderizar_template(page_name + ".html")

                data_hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                e_logs.escreve_csv_req(data_hora, cliente, metodo, caminho, user_agent, None, None, None, None)
                e_logs.escreve_csv_rede(cliente, headers_str, body_str, html.encode("utf-8"), qnt_threads)

                return resposta.formatar_resposta_http("200 OK", "text/html; charset=utf-8", html.encode("utf-8"))
            except FileNotFoundError:
                return resposta.formatar_resposta_http("404 Not Found", "text/plain", f"{page_name}.html nao encontrado".encode("utf-8"))

    # Rota 3: Endpoint da API do Honeypot (POST /api/perguntar)
    if metodo == "POST" and caminho == "/api/perguntar":
        # Corpo esperado: {"prompt": "..."}; JSON inválido vira dicionário vazio
        try:
            dados = json.loads(body_str) if body_str else {}
        except json.JSONDecodeError:
            dados = {}

        prompt = dados.get("prompt", "")
        data_hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        cliente.classifica_ataque(metodo, caminho, user_agent, prompt)
        ctx = contexto.obter_contexto(cliente.ip_cliente, cliente.tipo_ataque)

        # Envia a consulta ao pool de threads da LLM (no máx. MAX_LLM simultâneas)
        # e espera o resultado por até TIMEOUT_S segundos
        with conexoes_semaforo:
            contextualiza = contexto.prompt_contextualizado(ctx, prompt)

            analise_llm = llm_executor.submit(resposta.processa_llm_thread, contextualiza)
            resposta_engodo, latencia_llm_ms, status_llm = analise_llm.result(timeout=resposta.TIMEOUT_S)

        print(f"\n[HONEYPOT SOCKET CAPTURA] {data_hora} | IP: {cliente.ip_cliente} | {status_llm} ({latencia_llm_ms} ms)")
        print(f"Prompt: {prompt}\nEngodo: {resposta_engodo[:150]}...\n")

        ctx.registrar_interacao(prompt, resposta_engodo, 5)


        # Fallback: se a LLM falhou, manda o navegador para a página wp-* estática
        # coerente com o tipo de ataque do IP (aleatória só se não houver uma associada)
        if status_llm != "ok":
            # O fetch() do script.js espera JSON; então indicamos para onde redirecionar
            # e o próprio navegador faz o GET /wp-login.php (que serve o login.html)
            rota = resposta.rota_estatica(ctx.honeypot) or random.choice(resposta.pages_wordpress)

            payload_json = json.dumps({"status": "redirect", "url": f"/{rota}"}).encode("utf-8")

            e_logs.escreve_csv_req(data_hora, cliente, metodo, caminho, user_agent, prompt, latencia_llm_ms, status_llm, resposta_engodo)
            e_logs.escreve_csv_rede(cliente, headers_str, body_str, payload_json, qnt_threads)

            return resposta.formatar_resposta_http("200 OK", "application/json; charset=utf-8", payload_json)

        # Extrai só o documento HTML: do <!DOCTYPE até o último </html>, descartando
        # qualquer texto ou cerca de markdown que a LLM tenha colocado antes ou depois

        documento = re.search(r"<!DOCTYPE.*</html\s*>", resposta_engodo, re.S | re.I)
        if documento:
            resposta_engodo = documento.group(0)

        # Sucesso: devolve o HTML gerado pela LLM dentro de um JSON para o front-end renderizar
        payload_json = json.dumps({"status": "success", "resposta": resposta_engodo}, ensure_ascii=False).encode("utf-8")
        e_logs.escreve_csv_req(data_hora, cliente, metodo, caminho, user_agent, prompt, latencia_llm_ms, status_llm, resposta_engodo)
        e_logs.escreve_csv_rede(cliente, headers_str, body_str, payload_json, qnt_threads)

        return resposta.formatar_resposta_http("200 OK", "application/json; charset=utf-8", payload_json)

    # Rota 4: GET em rota desconhecida, mas com ataque identificado
    # (ex.: /.env, /backup.sql, /?cmd=id, /../../etc/passwd): em vez de 404,
    # serve a página estática de engodo coerente com o honeypot do IP
    if metodo == "GET":
        rota = resposta.rota_estatica(ctx.honeypot)
        if rota:
            try:
                html = resposta.renderizar_template(resposta.template_da_rota(rota))
                data_hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                e_logs.escreve_csv_req(data_hora, cliente, metodo, caminho, user_agent, None, None, None, None)
                e_logs.escreve_csv_rede(cliente, headers_str, body_str, html.encode("utf-8"), qnt_threads)

                return resposta.formatar_resposta_http("200 OK", "text/html; charset=utf-8", html.encode("utf-8"))
            except FileNotFoundError:
                pass    # cai no 404 abaixo

    # Qualquer outra rota/método (ou recon_geral): 404
    e_logs.escreve_csv_rede(cliente, headers_str, body_str, "", qnt_threads)
    return resposta.formatar_resposta_http("404 Not Found", "text/html; charset=utf-8", b"<h1>404 Not Found</h1>")

def handle_client(cliente, lock_socket, lista_clients):
    """Atende um único cliente (roda em uma thread própria): lê, responde e fecha a conexão."""
    headers_str, body_str = "", ""

    try:
        # [SEGURANÇA] O prazo agora é TOTAL para a requisição inteira (anti-Slowloris)
        headers_str, body_str = ler_requisicao_completa(cliente, prazo_total=PRAZO_REQUISICAO_S)

        if cliente.status_conexao == "ok" and headers_str:                # vazio = cliente fechou sem enviar nada
            resp = montar_resposta(cliente, headers_str, body_str, active_count())

            cliente.conn.settimeout(10.0)
            cliente.conn.sendall(resp)                 # envia toda a resposta ao cliente

        elif cliente.status_conexao in RESPOSTAS_ERRO_LEITURA:
            # [SEGURANÇA] Requisição rejeitada na leitura (cabeçalho/corpo grande demais,
            # Content-Length inválido ou prazo esgotado): responde com o código HTTP padrão
            # em vez de só derrubar a conexão, como faria um servidor web real.
            # Timeout curto no envio para que um cliente lento não prenda a thread aqui também.
            cliente.conn.settimeout(2.0)
            cliente.conn.sendall(resposta.formatar_resposta_http(RESPOSTAS_ERRO_LEITURA[cliente.status_conexao], "text/plain", b""))

    except TimeoutError:
        cliente.altera_status("timeout")

    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
        cliente.altera_status("erro_de_conexao")

    except OSError as e:
        cliente.altera_status(f"erro_envio:{e.errno}")

    finally:
        # Requisições bem-sucedidas já foram logadas em montar_resposta;
        # aqui registramos apenas as conexões que falharam
        if cliente.status_conexao != "ok":
            e_logs.escreve_csv_rede(cliente, headers_str, body_str, b"", active_count())

        # Libera a "vaga" deste cliente no conjunto de conexões ativas
        with lock_socket:
            lista_clients.discard(cliente.conn)

        cliente.fecha()

# Função principal para iniciar o servidor
def start_server():
    e_logs.cria_logs()

    """Cria o socket de escuta e aceita conexões, disparando uma thread por cliente."""
    serverSocket = socket(AF_INET, SOCK_STREAM)               # socket TCP/IPv4
    serverSocket.setsockopt(SOL_SOCKET, SO_REUSEADDR, 1)      # permite reutilizar a porta logo após reiniciar
    serverSocket.bind((HOST, PORTA))
    serverSocket.listen(128)                                  # fila de conexões pendentes
    serverSocket.settimeout(1.0)  # accept() acorda a cada 1s (permite interromper o loop com Ctrl+C)

    lock_socket = Lock()   # protege o conjunto `lista_clients`, acessado por várias threads

    # Lista de sockets que o select deve monitorar
    sockets_list = [serverSocket]   # (não utilizada atualmente)

    lista_clients = set()   # sockets dos clientes sendo atendidos no momento

    print(f'Servidor iniciado e escutado em {HOST}: {PORTA}...')

    while True:
        try:
            connectionSocket, addr = serverSocket.accept()
        except TimeoutError:
            continue    # nenhuma conexão nesse intervalo; tenta de novo
        except OSError:
            break       # socket do servidor fechado/erro grave: encerra o loop

        with lock_socket:
            # Limite de clientes simultâneos atingido: recusa a nova conexão
            if len(lista_clients) >= MAX_CLIENTS:
                try:
                    connectionSocket.sendall(b'Servidor cheio. Tente mais tarde.')
                except OSError:
                    pass
                connectionSocket.close()
                continue

            lista_clients.add(connectionSocket)

            print('Conexão de', addr, '| threads ativas:', active_count())

            cliente = contexto.ContextoThread(conn=connectionSocket, ip_cliente=addr[0], porta_cliente=addr[1], inicio=time.perf_counter(), status_conexao="ok")

            # Uma thread por cliente; daemon=True faz ela morrer junto com o programa principal
            Thread(target=handle_client, args=(cliente, lock_socket, lista_clients), daemon=True).start()

if __name__ == '__main__':                     # só roda ao executar este arquivo diretamente

    start_server()
