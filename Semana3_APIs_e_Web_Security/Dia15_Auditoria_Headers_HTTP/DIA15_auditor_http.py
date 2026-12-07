import sqlite3
import json

class AuditorHeadersHTTP():
    def __init__(self):
        self.conexao = sqlite3.connect('auditoria_http.db')
        self.cursor = self.conexao.cursor()
        self.headers_obrigatorios = ['Strict-Transport-Security', 
        'X-Content-Type-Options', 'X-Frame-Options']
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS relatorio_apis(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url_alvo TEXT NOT NULL UNIQUE,
                status_code INTEGER NOT NULL,
                headers_ausentes INTEGER NOT NULL,
                vazou_versao_server INTEGER NOT NULL,
                nivel_risco TEXT NOT NULL
            )
        ''')
        self.conexao.commit()

    def inspecionar_api(self, dados_api):
        contagem_headers = 0
        vazou_server = 0
        for header in self.headers_obrigatorios:
            if header not in dados_api['headers']:
                contagem_headers += 1

        if '/' in dados_api['headers']['Server']:
            vazou_server = 1

        if contagem_headers >= 2 or dados_api['status_code'] >= 500:
            nivel_risco = 'CRITICO'
        elif contagem_headers == 1 or vazou_server == 1:
            nivel_risco = 'MEDIO'
        else:
            nivel_risco = 'SEGURO'
        try:
            self.cursor.execute('''
                INSERT INTO relatorio_apis(url_alvo, status_code, 
                    headers_ausentes, vazou_versao_server, nivel_risco)
                    VALUES (?, ?, ?, ?, ?)
            ''', (dados_api['url_alvo'], dados_api['status_code'], 
                contagem_headers, vazou_server, nivel_risco))
            self.conexao.commit()
            return True
        except Exception as e:
            print(f'Erro ao inserir relatorio da api: {e}')
            return False

    def processar_lote_json(self, caminho_json):
        try:
            with open(caminho_json, 'r', encoding='utf-8') as arquivo:
                lista_apis = json.load(arquivo)
                for dados in lista_apis:
                    self.inspecionar_api(dados)
        except Exception as e:
            print(f'Erro ao abrir o arquivo: {e}')

    def listar_apis_vulneraveis(self):
        self.cursor.execute('''
            SELECT url_alvo, status_code, headers_ausentes, 
                vazou_versao_server, nivel_risco 
            FROM relatorio_apis WHERE nivel_risco != 'SEGURO'
        ''')
        lista_vulneraveis = self.cursor.fetchall()
        print(lista_vulneraveis)
        return lista_vulneraveis

    def resumo_por_nivel_risco(self):
        self.cursor.execute('''
            SELECT nivel_risco, COUNT(*) FROM relatorio_apis
             GROUP BY nivel_risco
        ''')
        resumo_nivel_risco = self.cursor.fetchall()
        print(resumo_nivel_risco)
        return resumo_nivel_risco


app = AuditorHeadersHTTP()

app.processar_lote_json('respostas_apis.json')
app.listar_apis_vulneraveis()
app.resumo_por_nivel_risco()