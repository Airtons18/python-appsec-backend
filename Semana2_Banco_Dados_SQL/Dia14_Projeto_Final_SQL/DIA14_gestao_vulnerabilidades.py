import sqlite3
import json

class GestorVulnerabilidadesSQL():
    def __init__(self):
        self.conexao = sqlite3.connect('devsecops_vulns.db')
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS aplicacoes(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome_app TEXT NOT NULL UNIQUE,
                linguagem TEXT NOT NULL
            )
        ''')
        self.conexao.commit()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS vulnerabilidades(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                id_app INTEGER NOT NULL,
                titulo_falha TEXT NOT NULL,
                severidade TEXT NOT NULL,
                status TEXT NOT NULL,
                FOREIGN KEY (id_app) REFERENCES aplicacoes (id) 
                    ON DELETE CASCADE
            )
        ''')
        self.conexao.commit()

    def cadastrar_aplicacao(self, nome_app, linguagem):
        try:
            self.cursor.execute('''
                INSERT INTO aplicacoes(nome_app, linguagem) VALUES
                    (?, ?)
            ''', (nome_app, linguagem, ))
            self.conexao.commit()
            print(f'Aplicação Cadastrada!')
            return True
        except Exception as e:
            print(f'Falha ao cadastrar aplicação {e}')
            return False

    def registrar_vulnerabilidade(self, id_app, titulo_falha, 
        severidade, status):
        try:
            self.cursor.execute('''
                INSERT INTO vulnerabilidades(id_app, titulo_falha,
                    severidade, status) VALUES (?, ?, ?, ?)
            ''', (id_app, titulo_falha, severidade, status, ))
            self.conexao.commit()
            print(f'Vulnerabilidade Cadastrada com Sucesso!')
            return True
        except Exception as e:
            print(f'Erro ao cadastrar vulnerabilidade {e}')
            return False        

    def importar_scan_log(self, caminho_arquivo):
        try:
            with open(caminho_arquivo, 'r', encoding='utf-8') as arquivo:
                for dados in arquivo:
                    dados = dados.strip()
                    info = dados.split(' | ')
                    if len(info) == 4 and info[0].isdigit() is True: #Verifica se tem 4 partes. e se a primeira é digito.
                        self.registrar_vulnerabilidade(
                            int(info[0]),
                            info[1],
                            info[2],
                            info[3]
                        )

                    else:
                        pass
            return True
        except Exception as e:
            print(f'Erro ao importar arquivo: {e}')
            return False

    def mitigar_vulnerabilidade(self, id_vuln):
        self.cursor.execute('''
            UPDATE vulnerabilidades SET status = 'CORRIGIDA'
                WHERE id = ?
        ''', (id_vuln, ))
        self.conexao.commit()
        print(f'Vulnerabilidade CORRIGIDA!')

    def listar_vulnerabilidades_abertas(self):
        self.cursor.execute('''
            SELECT aplicacoes.nome_app, vulnerabilidades.titulo_falha
            FROM aplicacoes
            INNER JOIN vulnerabilidades ON vulnerabilidades.id_app = aplicacoes.id
            WHERE vulnerabilidades.status = 'ABERTA'
        ''')
        lista_vuln = self.cursor.fetchall()
        return lista_vuln

    def resumo_criticas_por_app(self):
        self.cursor.execute('''
            SELECT aplicacoes.nome_app, COUNT(*) AS total
            FROM aplicacoes
            INNER JOIN vulnerabilidades ON aplicacoes.id = vulnerabilidades.id_app
            WHERE vulnerabilidades.severidade = 'CRITICA'
            GROUP BY aplicacoes.nome_app
        ''')
        resumo_por_app = self.cursor.fetchall()
        return resumo_por_app

    def detectar_apps_blindados(self):
        self.cursor.execute('''
            SELECT aplicacoes.nome_app
            FROM aplicacoes
            LEFT JOIN vulnerabilidades ON aplicacoes.id = vulnerabilidades.id_app
            WHERE vulnerabilidades.id IS NULL
        ''')
        detec_app_blindados = self.cursor.fetchall()
        return detec_app_blindados

    def exportar_dashborad_json(self, nome_arquivo_json):
        lista_vuln = self.listar_vulnerabilidades_abertas()
        res_cri_p_app = self.resumo_criticas_por_app()
        det_app_blin = self.detectar_apps_blindados()
        dashboard = {'Lista de Vulnerabilidades Abertas': lista_vuln,
                     'Lista de Vulnerabilidades Criticas por app': res_cri_p_app,
                     'Lista de APPs sem Vulnerabilidades': det_app_blin}
        with open(nome_arquivo_json, 'w', encoding='utf-8') as arquivo:
            json.dump(dashboard, arquivo, indent=4, ensure_ascii=False)
            arquivo.close()
        print(f'{nome_arquivo_json} Exportado com Sucesso!')

app = GestorVulnerabilidadesSQL()
#Cadastra 3 APPs 1 é 100% BLINDADO
app.cadastrar_aplicacao('API_Pagamentos_Pix', 'Python')
app.cadastrar_aplicacao('Portal_Web_Clientes', 'JavaScript')
app.cadastrar_aplicacao('Microsoft_Auth_IAM', 'Python')

app.importar_scan_log('scan_vulnerabilidades.log') ## Carregar as FALHAS ID 1 e 2
app.mitigar_vulnerabilidade(1) # Corrigir 1 falha. SQL Injection no Login
app.exportar_dashborad_json('dashboard_devsecops.json')


