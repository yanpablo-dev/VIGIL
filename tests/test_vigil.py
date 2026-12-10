"""Testes do servidor VIGIL: validacao, seguranca e o fluxo completo de um agente pela API.

    python -m unittest discover -s tests -v

Usa uma pasta temporaria (VIGIL_DATA) e sobe o servidor sem TLS em uma porta livre do localhost.
"""
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DADOS = tempfile.mkdtemp(prefix="vigil_testes_")
os.environ["VIGIL_DATA"] = DADOS
with open(os.path.join(DADOS, "config.json"), "w", encoding="utf-8") as f:
    json.dump({"host": "127.0.0.1", "port": 0, "tls": False}, f)
sys.path.insert(0, os.path.join(RAIZ, "server"))

import vigil_server as vs  # noqa: E402


class Validacao(unittest.TestCase):
    def test_vnum_aceita_so_numeros_dentro_da_faixa(self):
        self.assertEqual(vs.vnum(42.123, 0, 100), 42.12)
        self.assertIsNone(vs.vnum(101, 0, 100))
        self.assertIsNone(vs.vnum(-1, 0, 100))
        self.assertIsNone(vs.vnum("50", 0, 100))
        self.assertIsNone(vs.vnum(True, 0, 100))
        self.assertIsNone(vs.vnum(float("nan"), 0, 100))

    def test_vstr_corta_e_remove_bytes_nulos(self):
        self.assertEqual(vs.vstr("ab\x00cdef", 4), "abcd")
        self.assertEqual(vs.vstr({"x": 1}, 10), "")
        self.assertEqual(vs.vstr(None, 10), "")

    def test_clean_sample_descarta_amostra_antiga_e_valores_invalidos(self):
        t = int(time.time())
        self.assertIsNone(vs.clean_sample({"ts": t - 90000, "cpu": 10}, t))
        self.assertIsNone(vs.clean_sample("lixo", t))
        s = vs.clean_sample({"ts": t + 999, "cpu": 250, "ram": 40, "disks": [{"mount": "C:\\", "pct": 55}] * 50}, t)
        self.assertEqual(s["ts"], t)  # relogio adiantado e limitado ao horario do servidor
        self.assertIsNone(s["cpu"])
        self.assertEqual(s["ram"], 40.0)
        self.assertEqual(len(s["disks"]), 32)

    def test_listas_em_formato_errado_viram_lista_vazia(self):
        # agente com defeito (ou malicioso) mandando objeto/numero/texto onde deveria vir lista
        t = int(time.time())
        s = vs.clean_sample({"ts": t, "cpu": 5, "disks": {"/": 90}, "load": 3, "cpu_per_core": {"a": 1},
                             "temps": "quente", "processes": {}, "interfaces": [{"name": "eth0", "ips": {}}]}, t)
        self.assertEqual((s["cpu"], s["disks"], s["load"], s["cpu_per_core"], s["temps"]), (5, [], [], [], []))
        self.assertEqual(s["interfaces"][0]["ips"], [])
        self.assertEqual(vs.clean_info({"hostname": "pc", "ips": {"x": 1}})["ips"], [])

    def test_os_family(self):
        self.assertEqual(vs.os_family("Windows 11 Pro"), "windows")
        self.assertEqual(vs.os_family("Ubuntu 24.04 LTS"), "linux")
        self.assertEqual(vs.os_family("macOS Darwin"), "macos")
        self.assertEqual(vs.os_family("FreeBSD"), "other")
        self.assertEqual(vs.os_family(""), "")

    def test_merge_rules_nao_altera_o_padrao(self):
        r = vs.merge_rules(vs.DEFAULT_RULES, {"cpu": {"warn": 50}, "inexistente": {"x": 1}})
        self.assertEqual(r["cpu"]["warn"], 50)
        self.assertEqual(r["cpu"]["crit"], 90)
        self.assertNotIn("inexistente", r)
        self.assertEqual(vs.DEFAULT_RULES["cpu"]["warn"], 75)


class Seguranca(unittest.TestCase):
    def test_senha_pbkdf2(self):
        h = vs.hash_pw("senha-forte-123")
        self.assertNotIn("senha-forte-123", h)
        self.assertTrue(vs.check_pw("senha-forte-123", h))
        self.assertFalse(vs.check_pw("outra-senha", h))
        self.assertFalse(vs.check_pw("x", "formato-invalido"))
        self.assertNotEqual(h, vs.hash_pw("senha-forte-123"))  # sal aleatorio

    def test_formato_do_token(self):
        tok = vs.new_token()
        self.assertRegex(tok, vs.TOKEN_RE)
        self.assertNotEqual(tok, vs.new_token())

    def test_rate_limiter(self):
        rl = vs.RateLimiter()
        self.assertEqual([rl.allow("k", 1, 3) for _ in range(4)], [True, True, True, False])
        self.assertTrue(rl.allow("outra", 1, 3))

    def test_bloqueio_de_ip_apos_falhas(self):
        ft = vs.FailTracker(max_fails=3, window=60, block=60)
        self.assertFalse(ft.fail("1.2.3.4"))
        self.assertFalse(ft.fail("1.2.3.4"))
        self.assertTrue(ft.fail("1.2.3.4"))
        self.assertTrue(ft.is_blocked("1.2.3.4"))
        self.assertFalse(ft.is_blocked("5.6.7.8"))


class FluxoPelaApi(unittest.TestCase):
    """Administrador cadastra um computador; o agente se autentica e envia metricas."""

    @classmethod
    def setUpClass(cls):
        vs.CONFIG = vs.load_config()
        vs.db = vs.DB(os.path.join(DADOS, "vigil.db"))
        vs.ensure_org()
        cls.srv = vs.VigilServer(("127.0.0.1", 0), vs.Handler)
        cls.porta = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        cls.cookie = cls.csrf = ""

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        vs.db.c.close()
        logging_handlers = list(vs.log.handlers)
        for h in logging_handlers:
            h.close()
            vs.log.removeHandler(h)
        shutil.rmtree(DADOS, ignore_errors=True)

    def req(self, metodo, rota, corpo=None, token=None):
        c = http.client.HTTPConnection("127.0.0.1", self.porta, timeout=10)
        hd = {"Content-Type": "application/json"}
        if self.cookie:
            hd["Cookie"] = self.cookie
            hd["X-Vigil-CSRF"] = self.csrf
        if token:
            hd = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
        dados = json.dumps(corpo or {}).encode() if metodo != "GET" else None
        c.request(metodo, rota, body=dados, headers=hd)
        r = c.getresponse()
        out = (r.status, json.loads(r.read() or b"{}"), r.getheader("Set-Cookie"))
        c.close()
        return out

    def test_fluxo_completo(self):
        st, body, _ = self.req("GET", "/api/setup-status")
        self.assertEqual(st, 200)
        self.assertTrue(body["needs_setup"])

        st, body, _ = self.req("POST", "/api/setup", {"username": "admin", "password": "curta"})
        self.assertEqual(st, 400)
        st, _, _ = self.req("POST", "/api/setup", {"username": "admin", "password": "senha-de-teste-123"})
        self.assertEqual(st, 200)

        st, _, _ = self.req("POST", "/api/login", {"username": "admin", "password": "errada-errada"})
        self.assertEqual(st, 401)
        st, body, cookie = self.req("POST", "/api/login", {"username": "admin", "password": "senha-de-teste-123"})
        self.assertEqual(st, 200)
        self.assertIn("HttpOnly", cookie)
        type(self).cookie, type(self).csrf = cookie.split(";")[0], body["csrf"]

        csrf_ok = self.csrf
        type(self).csrf = "invalido"
        st, _, _ = self.req("POST", "/api/devices", {"name": "SRV-TESTE", "os": "Linux"})
        self.assertEqual(st, 403)  # sem o token CSRF certo nada e alterado
        type(self).csrf = csrf_ok

        st, body, _ = self.req("POST", "/api/devices", {"name": "SRV-TESTE", "os": "Linux", "ip": "10.0.0.9"})
        self.assertEqual(st, 200)
        token, dev_id = body["token"], body["device"]["id"]
        st, _, _ = self.req("POST", "/api/devices", {"name": "SRV-2", "ip": "999.1.1.1"})
        self.assertEqual(st, 400)

        st, _, _ = self.req("POST", "/agent/v1/hello", {}, token="vgl_" + "x" * 40)
        self.assertEqual(st, 401)  # token desconhecido e recusado

        st, body, _ = self.req("POST", "/agent/v1/hello", {
            "hostname": "srv-teste", "agent_version": "1.0.0", "primary_ip": "10.0.0.9",
            "os": {"system": "Linux", "pretty": "Ubuntu 24.04 LTS"}}, token=token)
        self.assertEqual(st, 200)
        self.assertEqual(body["device_id"], dev_id)
        self.assertNotIn("command", body)  # o servidor nunca envia comandos ao agente

        t = int(time.time())
        st, _, _ = self.req("POST", "/agent/v1/report", {"samples": [
            {"ts": t - 30, "cpu": 20, "ram": 40, "disk": 95, "disks": [{"mount": "/", "pct": 95}]},
            {"ts": t, "cpu": 25, "ram": 41, "disk": 95, "disks": [{"mount": "/", "pct": 95}]},
        ]}, token=token)
        self.assertEqual(st, 200)

        st, dev, _ = self.req("GET", "/api/devices/" + dev_id)
        self.assertEqual(st, 200)
        self.assertEqual(dev["status"], "online")
        self.assertEqual(dev["os_family"], "linux")
        self.assertEqual(dev["health"], "critical")

        st, alertas, _ = self.req("GET", "/api/alerts")
        self.assertEqual(st, 200)
        disco = [a for a in alertas if a["kind"] == "disk"]
        self.assertEqual(len(disco), 1)
        self.assertEqual(disco[0]["severity"], "critical")
        self.assertIn("em /", disco[0]["message"])

        st, _, _ = self.req("POST", "/agent/v1/report", {"samples": [
            {"ts": t + 1, "cpu": 25, "ram": 41, "disk": 60, "disks": [{"mount": "/", "pct": 60}]}]}, token=token)
        st, alertas, _ = self.req("GET", "/api/alerts")
        self.assertFalse([a for a in alertas if a["kind"] == "disk"])  # alerta fecha quando o disco normaliza

        # dispositivo revogado: o mesmo token deixa de funcionar na hora
        st, _, _ = self.req("POST", "/api/devices/" + dev_id + "/revoke")
        self.assertEqual(st, 200)
        st, _, _ = self.req("POST", "/agent/v1/report", {"samples": []}, token=token)
        self.assertEqual(st, 401)
        st, dev, _ = self.req("GET", "/api/devices/" + dev_id)
        self.assertEqual(dev["status"], "revoked")

    def test_arquivos_do_painel_nao_saem_da_pasta_web(self):
        c = http.client.HTTPConnection("127.0.0.1", self.porta, timeout=10)
        c.request("GET", "/../vigil_server.py")
        corpo = c.getresponse().read()
        c.close()
        self.assertNotIn(b"def main", corpo)  # devolve o painel, nunca o codigo do servidor
        self.assertIn(b"<html", corpo.lower())


if __name__ == "__main__":
    unittest.main()
