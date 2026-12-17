# DIA 25 (Semana 4 — QA Automation CI/CD + Fixação Autônoma de HTTPBearer/Depends)
# Docs oficiais FastAPI TestClient: https://fastapi.tiangolo.com/tutorial/testing/
# Docs oficiais Python unittest: https://docs.python.org/3/library/unittest.html
# Como rodar no terminal (dentro desta pasta — SEM precisar ligar o uvicorn!):
#   python -m unittest test_api_jwt_dia25.py -v
from main_dia24 import app
from fastapi.testclient import TestClient
import unittest

client = TestClient(app)


class TestQA(unittest.TestCase):

    def test_acesso_sem_token_bloqueado(self):
        resposta = client.get('/auditoria-seguranca')
        self.assertEqual(resposta.status_code, 401)

    def test_token_adulterado_bloqueado(self):
        resposta = client.get('/painel-usuario', headers={'Authorization': 'Bearer TOKEN_FALSO_HACKER'})
        self.assertEqual(resposta.status_code, 401)

    def test_login_senha_errada_401(self):
        resposta = client.post('/login', json={'usuario': 'Airton', 'senha': '123'})
        self.assertEqual(resposta.status_code, 401)

    def test_fluxo_analista_barrado_no_admin(self):
        resposta = client.post('/registrar', json={'usuario': 'Rapha', 'senha': 'Senha123', 'perfil': 'ANALISTA'})

        resposta = client.post('/login', json={'usuario': 'Rapha', 'senha': 'Senha123'})
        payload = resposta.json()
        resposta = client.get('/painel-usuario', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 200)
        resposta = client.get('/auditoria-seguranca', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 403)

    def test_fluxo_admin_aprovado_auditoria(self):
        resposta = client.post('/registrar', json={'usuario': 'Airton', 'senha': 'Senha123', 'perfil': 'ADMIN'})
        resposta = client.post('/login', json={'usuario': 'Airton', 'senha': 'Senha123'})
        payload = resposta.json()
        resposta = client.get('/auditoria-seguranca', headers={'Authorization': 'Bearer ' + payload['access_token']})
        payload_final = resposta.json()
        self.assertEqual(resposta.status_code, 200)
        self.assertEqual(payload_final['status_auditoria'], 'APROVADA')