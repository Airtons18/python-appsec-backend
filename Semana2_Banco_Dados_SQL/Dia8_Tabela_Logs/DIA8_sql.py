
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

Obj = BancoSIEM()
# 1. Ataque de SQL Injection (Risco CRITICO) - Tem aspas simples para testar se o seu "?" protegeu o banco!
Obj.registrar_incidente_db("45.33.32.156", "/login?user=admin' OR '1'='1", "CRITICO")
# 2. Tentativa de roubo do arquivo .env (Risco CRITICO)
Obj.registrar_incidente_db("185.220.101.5", "/.env", "CRITICO")
# 3. Página não encontrada (Risco MEDIO)
Obj.registrar_incidente_db("192.168.1.200", "/pagina-antiga", "MEDIO")
# 4. Acesso normal à Home (Risco BAIXO)
Obj.registrar_incidente_db("10.0.0.50", "/home", "BAIXO")

print(Obj.buscar_incidentes_criticos())

##  PARTE 2
print(60*'=')
print('PARTE 2')
print(60*'=')

Obj.buscar_por_ip('45.33.32.156')

Obj.elevar_severidade_ip('192.168.1.200')

Obj.limpar_incidentes_baixos()

print(Obj.buscar_incidentes_criticos())
