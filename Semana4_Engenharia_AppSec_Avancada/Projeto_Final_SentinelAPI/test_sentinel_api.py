# CAPSTONE SENTINEL API — DIA 29 (Sprint 3: Suíte Automatizada de QA & AppSec com unittest + TestClient)
# Docs oficiais unittest: https://docs.python.org/3/library/unittest.html
# Docs oficiais FastAPI TestClient: https://fastapi.tiangolo.com/tutorial/testing/
#
# Para rodar (dentro da pasta Projeto_Final_SentinelAPI):
#   python -m unittest test_sentinel_api.py -v
#
# Escreva sua suíte de testes 100% na mão abaixo:
from main_sentinel import app, banco
from fastapi.testclient import TestClient
import unittest

client = TestClient(app)

class TestSentinelAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banco.cursor.execute('DELETE FROM incidentes')
        banco.cursor.execute('DELETE FROM usuarios')
        banco.conexao.commit()
        with open('sentinel_soc.log', 'w', encoding='utf-8'):
            pass

    def test_01_health_check(self):
        resposta = client.get('/')
        self.assertEqual(resposta.status_code, 200)

    def test_02_registro_duplicado_e_login(self):
        resposta = client.post('/registrar', json={'usuario': 'admin_qa', 'senha': 'Senha123', 'perfil': 'ADMIN'})
        self.assertEqual(resposta.status_code, 200)
        resposta = client.post('/registrar', json={'usuario': 'analista_qa', 'senha': 'Senha123', 'perfil': 'ANALISTA'})
        self.assertEqual(resposta.status_code, 200)
        resposta = client.post('/registrar', json={'usuario': 'admin_qa', 'senha': 'Senha123', 'perfil': 'ADMIN'})
        self.assertEqual(resposta.status_code, 400)
        #Logando
        resposta = client.post('/login', json={'usuario': 'admin_qa', 'senha': 'Senha123'})
        self.assertEqual(resposta.status_code, 200)

    def test_03_brute_force_e_account_lockout_423(self):
        resposta = client.post('/registrar', json={'usuario': 'vitima_qa', 'senha': 'Senha123', 'perfil': 'ANALISTA'})
        resposta = client.post('/login', json={'usuario': 'vitima_qa', 'senha': 'senha123'}) #S minusculo
        self.assertEqual(resposta.status_code, 401)
        resposta = client.post('/login', json={'usuario': 'vitima_qa', 'senha': 'senha123'}) #S minusculo
        self.assertEqual(resposta.status_code, 401)
        resposta = client.post('/login', json={'usuario': 'vitima_qa', 'senha': 'senha123'}) #S minusculo
        self.assertEqual(resposta.status_code, 401)
        resposta = client.post('/login', json={'usuario': 'vitima_qa', 'senha': 'Senha123'}) #Senha CORRETA
        self.assertEqual(resposta.status_code, 423)

    def test_04_rbac_analista_barrado_no_desbloqueio_403(self):
        resposta = client.post('/login', json={'usuario': 'analista_qa', 'senha': 'Senha123'})
        payload = resposta.json()
        resposta = client.put('/admin/desbloquear/vitima_qa', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 403)

    def test_05_admin_desbloqueia_e_vitima_volta_a_logar(self):
        resposta = client.post('/login', json={'usuario': 'admin_qa', 'senha': 'Senha123'})
        payload = resposta.json()
        resposta = client.put('/admin/desbloquear/vitima_qa', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 200)
        resposta = client.put('/admin/desbloquear/fantasma', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 404)
        resposta = client.post('/login', json={'usuario': 'vitima_qa', 'senha': 'Senha123'})
        self.assertEqual(resposta.status_code, 200)

    def test_06_rotas_protegidas_bloqueiam_sem_token_ou_adulterado(self):
        resposta = client.get('/incidentes')
        self.assertIn(resposta.status_code, (401, 403))
        resposta = client.get('/incidentes', headers={'Authorization': 'Bearer token.falso.adulterado'})
        self.assertEqual(resposta.status_code, 401)

    def test_07_ciclo_incidente_inner_join_e_mitigacao(self):
        resposta = client.post('/login', json={'usuario': 'admin_qa', 'senha': 'Senha123'}) 
        payload = resposta.json()
        resposta = client.post('/incidentes', json={'ip_atacante': '147.169.200.1', 'rota': '/.env?cpf=987.654.321-00', 'severidade': 'CRITICAL'} ,headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 200)
        resposta = client.get('/incidentes', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 200)
        result = resposta.json()
        resposta = client.put(f'/incidentes/{result[0][0]}/mitigar', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 200)
        resposta = client.put(f'/incidentes/{result[0][0]}/mitigar', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 404)
        resposta = client.get('/incidentes', headers={'Authorization': 'Bearer ' + payload['access_token']})
        result = resposta.json()
        self.assertEqual(result[0][5], 'MITIGADO')

    def test_08_auditoria_log_sanitizado_lgpd(self, caminho_log='sentinel_soc.log'):
        with open(caminho_log, 'r', encoding='utf-8') as arquivo:
            conteudo = arquivo.read()
            self.assertIn('***CPF-OCULTO***', conteudo)
            self.assertNotIn('987.654.321-00', conteudo)

    def test_09_bloqueio_bola_idor_mitigar_incidente_alheio_403(self):
        resposta = client.post('/login', json={'usuario': 'analista_qa', 'senha': 'Senha123'}) 
        payload = resposta.json()
        resposta = client.get('/incidentes', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 200)
        result = resposta.json()
        resposta = client.put(f'/incidentes/{result[0][0]}/mitigar', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 403)
        resposta = client.post('/incidentes', json={'ip_atacante': '193.169.98.45', 'rota': '/client?cpf=987.654.321-00', 'severidade': 'CRITICAL'} ,headers={'Authorization': 'Bearer ' + payload['access_token']})
        resposta = client.get('/incidentes', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 200)
        result = resposta.json()
        resposta = client.put(f'/incidentes/{result[-1][0]}/mitigar', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 200)

    def test_10_metricas_soc_rbac_admin_200_e_analista_403(self):
        resposta = client.post('/login', json={'usuario': 'analista_qa', 'senha': 'Senha123'}) 
        payload = resposta.json()        
        resposta = client.get('/admin/metricas', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 403)
        resposta = client.post('/login', json={'usuario': 'admin_qa', 'senha': 'Senha123'}) 
        payload = resposta.json()            
        resposta = client.get('/admin/metricas', headers={'Authorization': 'Bearer ' + payload['access_token']})
        self.assertEqual(resposta.status_code, 200)        