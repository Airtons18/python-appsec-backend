import sqlite3
import json

class MonitorSegurancaAPI():
    def __init__(self):
        self.conexao = sqlite3.connect('monitor_api_bancaria.db')
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS requisicoes_api(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                usuario_id INTEGER NOT NULL,
                perfil TEXT NOT NULL,
                recurso_conta_id INTEGER NOT NULL,
                ip_origem TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                ataque_idor INTEGER NOT NULL
            )
        ''')
        self.conexao.commit()

    def registrar_requisicao(self, req):
        idor = 0
        admin = 0
        if req['perfil_usuario'] == 'ADMIN' and req['usuario_autenticado_id'] == 1:
            print(f'ADMIN IDENTIFICADO')
            admin = 1
        elif req['usuario_autenticado_id'] != req['recurso_conta_id']:
            print(f'Tentativa de BOLA/IDOR')
            idor = 1
        try:
            self.conexao.execute('''
                INSERT INTO requisicoes_api(timestamp, usuario_id, perfil,
                    recurso_conta_id, ip_origem, endpoint, ataque_idor) VALUES
                    (?, ?, ?, ?, ?, ?, ?)
            ''', (req['timestamp'], req['usuario_autenticado_id'], 
                req['perfil_usuario'], req['recurso_conta_id'], req['ip_origem'], 
                req['endpoint'], idor, ))
            self.conexao.commit()
            print(f'[REQ] Cadastrada com Sucesso!')
            return True
        except Exception as e:
            print(f'[REQ] Erro ao cadastrar: {e}')

    def importar_trafego(self, caminho_arquivo):
        try:
            with open(caminho_arquivo, 'r', encoding='utf-8') as arquivo:
                requisicoes = json.load(arquivo)
                for dados in requisicoes:
                    self.registrar_requisicao(dados)
            return True
        except Exception as e:
            print(f'Erro ao Abrir arquivo de importação: {e}')
            return False

    def listar_atacantes_idor(self):
        self.cursor.execute('''
            SELECT ip_origem, COUNT(*) FROM requisicoes_api 
                WHERE ataque_idor = 1 GROUP BY ip_origem 
                ORDER BY COUNT(*) DESC
        ''')
        listar_atacantes = self.cursor.fetchall()
        print(listar_atacantes)
        return listar_atacantes

    def detectar_abuso_rate_limit(self, limite_requisicoes):
        self.cursor.execute('''
            SELECT ip_origem, COUNT(*) as total FROM requisicoes_api
                GROUP BY ip_origem 
                HAVING total >= ?
                ORDER BY total DESC
        ''', (limite_requisicoes, ))
        detectar_rate_limit = self.cursor.fetchall()
        print(detectar_rate_limit)
        return detectar_rate_limit

    def exportar_alerta_soc(self, caminho_saida_json, limite_requisicoes):
        atacantes = self.listar_atacantes_idor()
        rate_limit = self.detectar_abuso_rate_limit(limite_requisicoes)
        alerta = {
            'atacantes': atacantes,
            'abuso_rate_limit': rate_limit
        }
        with open(caminho_saida_json, 'w', encoding='utf8') as arquivo:
            json.dump(alerta, arquivo, indent=4, ensure_ascii=False)
        print(f'{caminho_saida_json} Arquivo exportado com SUCESSO!')

app = MonitorSegurancaAPI()

app.importar_trafego('trafego_api_bancaria.json')
app.exportar_alerta_soc('alerta_soc_api.json', 4)
