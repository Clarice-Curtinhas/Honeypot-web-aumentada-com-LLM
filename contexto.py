from dataclasses import dataclass, field
from socket import socket
import time

#=============================================
# Classe para guradar mais facilmente o contexto de cada Thread/Cliente no contexto de threads persistentes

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

    def altera_status(self, novo_status) -> None:
        self.status_conexao = novo_status