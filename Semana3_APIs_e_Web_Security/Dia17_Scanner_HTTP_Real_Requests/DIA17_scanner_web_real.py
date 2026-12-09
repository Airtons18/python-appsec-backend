import requests
import sqlite3

class ScannerWebReal:
    def __init__(self):
        self.conexao = sqlite3.connect('scanner_web_real.db')
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS auditoria_sites(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL UNIQUE,
                status_http INT NOT NULL,
                server_header TEXT NOT NULL,
                headers_faltando INTEGER NOT NULL,
                status_seguranca TEXT NOT NULL
            )
        ''')
        self.conexao.commit()

    def escanear_url(self, url):
        try:
            resposta = requests.get(url, timeout=5)
            status = resposta.status_code
            headers = resposta.headers
            verifica_headers = 0
            headers_obrigatorio = ['Strict-Transport-Security', 'X-Content-Type-Options', 'X-Frame-Options']
            if 'Server' not in headers:
                headers['Server'] = 'OCULTO'
            else:
                if headers['Server'] is None:
                    headers['Server'] = 'OCULTO'
                else:
                    pass
        
            for dados in headers_obrigatorio:
                if dados not in headers:
                    verifica_headers += 1

            if verifica_headers >= 2 or status >= 500:
                status_seguranca = 'VULNERAVEL'
            elif verifica_headers == 1:
                status_seguranca = 'ALERTA'
            else:
                status_seguranca = 'SEGURO'
            self.cursor.execute('''
                INSERT INTO auditoria_sites (url, status_http, server_header,
                headers_faltando, status_seguranca) VALUES (?, ?, ?, ?, ?)
            ''', (url, status, headers['Server'], verifica_headers, status_seguranca, ))
            self.conexao.commit()
            return True

        except Exception as e:
            print(f'Erro ao scanear url: {e}')
            return False

    def escanear_lista(self, lista_urls):
        try:
            for url in lista_urls:
                self.escanear_url(url)
            return True
        except Exception as e:
            print(f'Erro ao escanear LISTA: {e}')
            return False

    def relatorio_geral(self):
        self.cursor.execute('''
            SELECT * FROM auditoria_sites ORDER BY headers_faltando DESC
        ''')
        relatorio = self.cursor.fetchall()
        print(relatorio)
        return relatorio

app = ScannerWebReal()

lista_urls = ['https://api.github.com', 'https://www.google.com', 'https://www.python.org',
            'https://httpbin.org/status/500',
            'https://site-falso-que-nao-existe-999.com']
app.escanear_lista(lista_urls)
app.relatorio_geral()