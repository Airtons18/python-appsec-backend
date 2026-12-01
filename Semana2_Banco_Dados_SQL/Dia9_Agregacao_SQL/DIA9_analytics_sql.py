
import sqlite3

class BancoSIEM:

    def __init__(self):
        self.conexao = sqlite3.connect("siem_seguranca.db")
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS incidentes(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                rota TEXT NOT NULL,
                severidade TEXT NOT NULL
            )

        ''')
        self.conexao.commit()
    def registrar_incidente_db(self, ip, rota, severidade):
        self.cursor.execute('INSERT INTO incidentes (ip, rota, severidade) VALUES (?, ?, ?)', (ip, rota, severidade))
        self.conexao.commit()
        print('DADOS Salvos.')

    def buscar_incidentes_criticos(self):
        self.cursor.execute('''
            SELECT * FROM incidentes WHERE severidade='CRITICO'
        ''')
        dados = self.cursor.fetchall()
        for linha in dados:
            print(linha)
        return dados

    def buscar_por_ip(self, ip):
        self.cursor.execute('''
            SELECT * FROM incidentes WHERE ip = ?
        ''', (ip,), )
        resultado = self.cursor.fetchall()
        print(resultado)
        return resultado

    def elevar_severidade_ip(self, ip):
        self.cursor.execute('''
            UPDATE incidentes SET severidade='CRITICO' WHERE ip = ?
        ''', (ip,),)
        self.conexao.commit()

    def limpar_incidentes_baixos(self):
        self.cursor.execute('''
            DELETE FROM incidentes WHERE severidade = 'BAIXO'
        ''')
        self.conexao.commit()

    def  ranking_ips_atacantes(self):
        self.cursor.execute('''
            SELECT ip, COUNT(*) as total FROM incidentes GROUP BY ip ORDER BY total DESC

        ''')
        rank_ip = self.cursor.fetchall()
        print(rank_ip)
        return rank_ip

    def resumo_por_severidade(self):
        self.cursor.execute('''
            SELECT severidade, COUNT(*) as total FROM incidentes GROUP BY severidade


        ''')
        re_severidade = self.cursor.fetchall()
        print(re_severidade)
        return re_severidade

    def buscar_rota_contendo(self, termo_busca):
        self.cursor.execute('''
            SELECT * FROM incidentes WHERE rota LIKE ?
        ''', (f'%{termo_busca}%', ))
        b_rota = self.cursor.fetchall()
        print(b_rota)
        return b_rota

    def buscar_reincidentes_sql(self, minimo_ataque):
        self.cursor.execute('''
            SELECT ip, COUNT(*) as total FROM incidentes GROUP BY ip 
            HAVING total >= ? ORDER BY total DESC
        
        ''', (minimo_ataque,))
        b_reincidentes = self.cursor.fetchall()
        print(b_reincidentes)
        return b_reincidentes

    def importar_log_para_banco(self, caminho_arquivo):
        try:
            with open(caminho_arquivo, 'r', encoding='utf-8') as arquivo:
                for dados in arquivo:
                    dados = dados.strip()
                    info = dados.split(' | ')
                    if len(info) == 3:
                        self.registrar_incidente_db(info[0], info[1], info[2])
                    else:
                        pass
        except Exception as erro:   
            print(f'{erro} Erro ao abrir arquivo. {caminho_arquivo}')
    
Obj = BancoSIEM()
# 1. Ataque de SQL Injection (Risco CRITICO) - Tem aspas simples para testar se o seu "?" protegeu o banco!
#Obj.registrar_incidente_db("45.33.32.156", "/login?user=admin' OR '1'='1", "CRITICO")
# 2. Tentativa de roubo do arquivo .env (Risco CRITICO)
#Obj.registrar_incidente_db("185.220.101.5", "/.env", "CRITICO")
# 3. Página não encontrada (Risco MEDIO)
#Obj.registrar_incidente_db("192.168.1.200", "/pagina-antiga", "MEDIO")
# 4. Acesso normal à Home (Risco BAIXO)
#Obj.registrar_incidente_db("10.0.0.50", "/home", "BAIXO")

#print(Obj.buscar_incidentes_criticos())


print(60*'=')
Obj.ranking_ips_atacantes()

Obj.resumo_por_severidade()

Obj.buscar_rota_contendo("login")

Obj.importar_log_para_banco('novos_ataques_dia9.log')

Obj.buscar_reincidentes_sql(2)
