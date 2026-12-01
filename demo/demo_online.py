"""VIGIL - demonstracao online (ex.: Render).

Sobe o servidor central sem TLS (o HTTPS fica com a hospedagem), cria um usuario de demonstracao
e simula uma rede ficticia de computadores que conversam com o servidor pelo MESMO protocolo dos
agentes de verdade (/agent/v1/hello e /agent/v1/report, com token individual).

    python demo/demo_online.py

Variaveis: PORT (padrao 8080), VIGIL_DATA (padrao: pasta temporaria). Nada aqui e dado real;
os dados somem a cada reinicio.
"""
import json
import math
import os
import random
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(AQUI), "server"))

PORT = int(os.environ.get("PORT") or 8080)
DATA = os.environ.get("VIGIL_DATA") or tempfile.mkdtemp(prefix="vigil_demo_")
os.environ["VIGIL_DATA"] = DATA
os.environ["VIGIL_DEMO_ONLINE"] = "1"
os.makedirs(DATA, exist_ok=True)
with open(os.path.join(DATA, "config.json"), "w", encoding="utf-8") as f:
    json.dump({"host": "0.0.0.0", "port": PORT, "tls": False, "trust_proxy_headers": True}, f)

import vigil_server as vs  # noqa: E402

USUARIO, SENHA = "demo", "demo12345"
INTERVALO = 30
HISTORICO_H = 6
MiB = 1024 * 1024
GiB = 1024 * MiB

# nome, sistema, grupo, local, IP, nucleos, RAM (GiB), discos [(ponto, GiB, % base)], perfil
COMPUTADORES = [
    ("SRV-ARQUIVOS", "Ubuntu 24.04 LTS", "Servidores", "Sala de servidores", "10.0.0.10", 8, 32,
     [("/", 120, 41), ("/srv/arquivos", 2000, 67)], "estavel"),
    ("SRV-BANCO", "Debian GNU/Linux 12", "Servidores", "Sala de servidores", "10.0.0.11", 16, 64,
     [("/", 120, 38), ("/var/lib/postgresql", 1000, 87)], "disco"),
    ("SRV-AD01", "Windows Server 2022 Standard", "Infraestrutura", "Sala de servidores", "10.0.0.5", 4, 16,
     [("C:\\", 240, 52)], "estavel"),
    ("FIN-01", "Windows 11 Pro", "Financeiro", "2º andar", "10.0.1.21", 6, 16, [("C:\\", 480, 58)], "escritorio"),
    ("FIN-02", "Windows 11 Pro", "Financeiro", "2º andar", "10.0.1.22", 6, 16, [("C:\\", 480, 44)], "ram"),
    ("ADM-RECEPCAO", "Windows 10 Pro", "Administrativo", "Térreo", "10.0.1.30", 4, 8, [("C:\\", 240, 71)], "escritorio"),
    ("DEV-NOTE-03", "Fedora Linux 41", "Desenvolvimento", "Home office", "10.0.2.43", 12, 32,
     [("/", 512, 63)], "cpu"),
    ("NOTE-DIRETORIA", "Windows 11 Pro", "Estações de trabalho", "3º andar", "10.0.1.50", 8, 16,
     [("C:\\", 512, 35)], "offline"),
]

PROCESSOS = {
    "linux": ["systemd", "postgres", "nginx", "python3", "sshd", "smbd", "node", "dockerd"],
    "windows": ["explorer.exe", "chrome.exe", "OUTLOOK.EXE", "EXCEL.EXE", "Teams.exe", "svchost.exe",
                "MsMpEng.exe", "lsass.exe"],
}


def bloqueado(*_):
    raise vs.ApiError(403, "Na demonstração online esta ação está desativada")


def proteger_rotas():
    """Senhas, usuários e a remoção ou revogação de computadores ficam bloqueadas na demonstração."""
    proibidas = {("POST", "/api/me/password"), ("POST", "/api/users"), ("DELETE", r"/api/users/(\d+)"),
                 ("DELETE", "/api/devices/" + vs.DEVICE_ID_RE),
                 ("POST", "/api/devices/" + vs.DEVICE_ID_RE + "/revoke"),
                 ("POST", "/api/devices/" + vs.DEVICE_ID_RE + "/reissue")}
    vs.ROUTES[:] = [(m, rx, bloqueado if (m, rx.pattern[1:-1]) in proibidas else fn, auth)
                    for m, rx, fn, auth in vs.ROUTES]


class Simulado:
    def __init__(self, spec, org, grupos):
        (self.nome, self.so, grupo, local, self.ip, self.cores, self.ram_gib, self.discos, self.perfil) = spec
        self.familia = "windows" if "Windows" in self.so else "linux"
        self.id, self.token, t = uuid.uuid4().hex, vs.new_token(), vs.now()
        self.boot = t - random.randint(2, 20) * 86400
        self.fase = random.random() * math.tau
        self.rx_total = random.randint(50, 500) * GiB
        self.tx_total = random.randint(20, 200) * GiB
        vs.db.x("INSERT INTO devices(id, org_id, name, os_declared, ip_declared, group_id, location, description, "
                "token_hash, token_created_at, created_at, status, os_family, interval) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (self.id, org, self.nome, "Windows" if self.familia == "windows" else "Linux", self.ip,
                 grupos.get(grupo), local, "Computador fictício da demonstração", vs.sha(self.token), t,
                 t - HISTORICO_H * 3600, "pending", self.familia, INTERVALO))

    def valores(self, ts):
        hora = (ts % 86400) / 3600
        onda = math.sin(ts / 900 + self.fase)
        base = {"estavel": 18, "disco": 34, "escritorio": 22, "ram": 28, "cpu": 45, "offline": 15}[self.perfil]
        cpu = base + 10 * onda + random.uniform(-6, 6) + (8 if 9 <= hora <= 18 else 0)
        if self.perfil == "cpu" and math.sin(ts / 1500 + self.fase) > 0.55:
            cpu = random.uniform(88, 97)  # compilações longas
        ram = {"ram": 84, "disco": 71, "estavel": 46}.get(self.perfil, 55) + 4 * onda + random.uniform(-2, 2)
        discos = [(p, tam, min(99, pct + 0.3 * onda)) for p, tam, pct in self.discos]
        temp = 42 + cpu * 0.35 + random.uniform(-2, 2)
        rx = max(0, (2 if self.perfil in ("estavel", "disco") else 0.4) * MiB * (1.2 + onda) + random.uniform(0, MiB))
        tx = rx * random.uniform(0.2, 0.6)
        return (max(1, min(100, cpu)), max(5, min(100, ram)), discos, temp, rx, tx)

    def amostra(self, ts):
        cpu, ram, discos, temp, rx, tx = self.valores(ts)
        self.rx_total += rx * INTERVALO
        self.tx_total += tx * INTERVALO
        procs = random.sample(PROCESSOS[self.familia], 6)
        return {
            "ts": ts, "cpu": round(cpu, 1),
            "cpu_per_core": [round(max(0, min(100, cpu + random.uniform(-15, 15))), 1) for _ in range(self.cores)],
            "ram": round(ram, 1), "ram_total": self.ram_gib * GiB, "ram_used": int(self.ram_gib * GiB * ram / 100),
            "swap": round(random.uniform(0, 12), 1), "disk": round(max(d[2] for d in discos), 1),
            "uptime": ts - self.boot, "load": [round(cpu / 25, 2), round(cpu / 28, 2), round(cpu / 30, 2)],
            "temp": round(temp, 1), "proc_count": random.randint(140, 320),
            "net": {"rx_bps": int(rx), "tx_bps": int(tx), "rx_total": int(self.rx_total), "tx_total": int(self.tx_total)},
            "disks": [{"mount": p, "fs": "NTFS" if self.familia == "windows" else "ext4", "total": tam * GiB,
                       "used": int(tam * GiB * pct / 100), "pct": round(pct, 1)} for p, tam, pct in discos],
            "temps": [{"label": "CPU Package", "c": round(temp, 1)}],
            "processes": [{"pid": random.randint(300, 30000), "name": n, "cpu": round(random.uniform(0, cpu / 3), 1),
                           "mem": round(random.uniform(0.5, 9), 1), "mem_mb": round(random.uniform(40, 1800), 1)}
                          for n in procs],
            "interfaces": [{"name": "Ethernet" if self.familia == "windows" else "eth0", "rx_bps": int(rx),
                            "tx_bps": int(tx), "ips": [self.ip]}],
        }

    def historico(self, t):
        """Grava direto no banco as ultimas horas de metricas, para os graficos ja abrirem preenchidos."""
        fim = t - 2 * 3600 if self.perfil == "offline" else t - INTERVALO
        linhas = []
        for ts in range(t - HISTORICO_H * 3600, fim, 60):
            cpu, ram, discos, temp, rx, tx = self.valores(ts)
            linhas.append((self.id, ts, 1, round(cpu, 1), round(ram, 1), round(max(d[2] for d in discos), 1),
                           int(rx), int(tx), round(temp, 1)))
        vs.db.many("INSERT INTO metrics(device_id, ts, live, cpu, ram, disk, net_rx, net_tx, temp) "
                   "VALUES(?,?,?,?,?,?,?,?,?)", linhas)
        return fim

    def info(self):
        return {"agent_version": "1.0.0", "hostname": self.nome.lower(), "primary_ip": self.ip, "ips": [self.ip],
                "os": {"system": "Windows" if self.familia == "windows" else "Linux", "release": "",
                       "version": "", "pretty": self.so, "arch": "AMD64" if self.familia == "windows" else "x86_64"},
                "boot_time": self.boot, "cpu_model": "Intel(R) Core(TM) i7 (fictício)", "cpu_count": self.cores // 2,
                "cpu_threads": self.cores, "ram_total": self.ram_gib * GiB}

    def chamar(self, rota, corpo):
        req = urllib.request.Request(f"http://127.0.0.1:{PORT}{rota}", data=json.dumps(corpo).encode(),
                                     headers={"Authorization": "Bearer " + self.token,
                                              "Content-Type": "application/json", "X-Forwarded-For": self.ip}, method="POST")
        with urllib.request.urlopen(req, timeout=15) as r:
            resp = json.loads(r.read())
        if resp.get("new_token"):  # rotacao de token pedida pelo painel: o agente adota o novo
            self.token = resp["new_token"]
        return resp


def esperar_servidor():
    while True:
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            return
        except OSError:
            time.sleep(0.3)


def preparar():
    esperar_servidor()
    org = vs.ensure_org()
    vs.db.x("UPDATE orgs SET name=? WHERE id=?", ("Empresa Exemplo (demonstração)", org))
    if not vs.db.one("SELECT id FROM users WHERE username=?", (USUARIO,)):
        vs.db.x("INSERT INTO users(org_id, username, pw, role, created_at) VALUES(?,?,?,?,?)",
                (org, USUARIO, vs.hash_pw(SENHA), "admin", vs.now()))
    grupos = {g["name"]: g["id"] for g in vs.db.q("SELECT id, name FROM device_groups WHERE org_id=?", (org,))}
    sims = [Simulado(spec, org, grupos) for spec in COMPUTADORES]
    t = vs.now()
    for s in sims:
        fim = s.historico(t)
        s.chamar("/agent/v1/hello", s.info())
        if s.perfil == "offline":  # parou de responder ha duas horas
            vs.db.x("UPDATE devices SET status='offline', last_seen=?, last_metrics_at=? WHERE id=?", (fim, fim, s.id))
            dev = vs.db.one("SELECT * FROM devices WHERE id=?", (s.id,))
            vs.add_event(org, dev, "disconnect", s.ip, "Sem comunicação há 2 h")
            vs.open_alert(dev, "offline", "critical", "Computador ficou offline (sem comunicação há 2 h)")
            vs.db.x("UPDATE events SET ts=? WHERE device_id=?", (fim, s.id))
            vs.db.x("UPDATE alerts SET opened_at=?, updated_at=? WHERE device_id=?", (fim + 90, fim + 90, s.id))
    return [s for s in sims if s.perfil != "offline"]


def simular():
    try:
        sims = preparar()
    except Exception:
        vs.log.exception("Falha ao preparar a demonstração")
        return
    vs.log.info("Demonstração pronta: entre com o usuário '%s' e a senha '%s'", USUARIO, SENHA)
    while True:
        for s in sims:
            try:
                s.chamar("/agent/v1/report", {"samples": [s.amostra(vs.now())]})
            except (urllib.error.URLError, OSError, ValueError) as e:
                vs.log.info("Simulação de %s: %s", s.nome, e)
        time.sleep(INTERVALO)


if __name__ == "__main__":
    proteger_rotas()
    threading.Thread(target=simular, daemon=True, name="simulador").start()
    vs.main()
