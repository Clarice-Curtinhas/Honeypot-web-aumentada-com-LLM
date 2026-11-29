from threading import Lock
from dataclasses import dataclass, field
from socket import socket
import time

# Possíveis formas de identificação do tipo de ataque
exfiltracao = [".env", ".git", "config", "backup", ".sql"]
injecao = ["cmd", "shell", "passwd", "jndi", "exec", "union select", "../"]

DURACAO_SESSAO_S = 120.0

@dataclass
class ContextoThread:
    conn: socket
    ip_cliente: str
    porta_cliente: int
    inicio: float = field(default_factory=time.perf_counter)
    tipo_ataque: str = "desconhecido"
    status_conexao: str = "ok"

    def fecha(self) -> None:
        try:
            self.conn.close()
        except OSError:
            pass

    def __getattribute__(self, name):
        return super().__getattribute__(name)

    def altera_status(self, novo_status: str) -> None:
        self.status_conexao = novo_status

    def classifica_ataque(self, metodo: str, caminho: str, user_agent: str, prompt: str) -> None:
        info = f"{caminho} {user_agent} {prompt}".lower()

        if "wp-" in caminho.lower() or "wordpress" in info:
            self.tipo_ataque = "wordpress_alvo"
            return

        if any(p in caminho.lower() for p in exfiltracao):
            self.tipo_ataque = "exfiltracao_sensivel"
            return

        if any(i in info for i in injecao):
            self.tipo_ataque = "exploracao_injecao"
            return 

        if metodo == "POST" and caminho == "/api/perguntar":
            self.tipo_ataque = "engodo_interativo"
            return

        self.tipo_ataque = "recon_geral"

@dataclass
class ContextoIP:
    ip_cliente: str
    duracao_s: float = DURACAO_SESSAO_S
    tipo_ataque: str = "recon_geral"
    honeypot: str = "servidor_web_padrao"
    criado_em: float = field(default_factory=time.monotonic)
    expira_em: float = field(init=False)
    historico: list[dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.renovar()

    def expirado(self, agora: float | None = None) -> bool:
        ref = time.monotonic() if agora is None else agora
        return ref >= self.expira_em

    def renovar(self, agora: float | None = None) -> None:
        ref = time.monotonic() if agora is None else agora
        self.expira_em = ref + self.duracao_s

    def definir_ataque(self, novo_tipo: str) -> None:
        # Mantém a classificação consistente durante a janela; só atualiza se sair de recon_geral
        if self.tipo_ataque == "recon_geral" and novo_tipo != "recon_geral":
            self.tipo_ataque = novo_tipo
            self.honeypot = self._mapear_honey(novo_tipo)

    def _mapear_honey(self, tipo: str) -> str:
        mapa = {
            "wordpress_alvo": "painel_wordpress_antigo",
            "exfiltracao_sensivel": "arquivos_config_sistema",
            "exploracao_injecao": "shell_aplicacao_simulada",
            "engodo_interativo": "assistente_interno_ficticio",
        }
        return mapa.get(tipo, "servidor_web_padrao")

    def registrar_interacao( self, prompt: str, resposta: str, max_turnos: int = 4) -> None:
        self.historico.append({"prompt": prompt, "resposta": resposta})
        self.historico = self.historico[-max_turnos:]

#=============================================

sessoes_lock = Lock()
contextos_por_ip: dict[str, ContextoIP] = {}

def obter_contexto(ip: str, tipo_detectado: str) -> ContextoIP:
    agora = time.monotonic()
    with sessoes_lock:
        # Remove contextos expirados
        vencidos = []

        for ips, context in contextos_por_ip.items():
            if context.expirado(agora):
                vencidos.append(ips)

        # vencidos = [k for k, c in contextos_por_ip.items() if c.expirado(agora)]

        for k in vencidos:
            del contextos_por_ip[k]

        ctx = contextos_por_ip.get(ip)

        if ctx is None:
            ctx = ContextoIP(ip_cliente=ip, duracao_s=DURACAO_SESSAO_S)
            ctx.definir_ataque(tipo_detectado)
            contextos_por_ip[ip] = ctx
        else:
            ctx.renovar(agora)
            ctx.definir_ataque(tipo_detectado)

        return ctx

def prompt_contextualizado(ctx: ContextoIP, prompt_atual: str) -> str:
    contexto_ip = [f"Contexto do cliente: {ctx.honeypot} (ataque: {ctx.tipo_ataque}).",
                    "Crie respostas coerentes com as respostas anteriores deste cliente.",]

    if ctx.historico:
        contexto_ip.append("Histórico recente:")

        for turno in ctx.historico:
            contexto_ip.append(f"- Cliente: {turno['prompt']}")
            contexto_ip.append(f"- Resposta antiga: {turno['resposta'][:250]}")

    contexto_ip.append(f"Reqisição atual: {prompt_atual}")

    return "\n".join(contexto_ip)