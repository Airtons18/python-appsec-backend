import sqlite3

class RepositorioSIEM:
    def __init__(self):
        self.conexao =  sqlite3.connect('api_siem.db', check_same_thread=False)
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS incidentes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_origem TEXT NOT NULL,
                rota TEXT NOT NULL,
                severidade TEXT NOT NULL
            )
        ''')
        self.conexao.commit()

    def registrar_incidente(self, ip_origem, rota, severidade):
        try:
            self.cursor.execute('''
                INSERT INTO incidentes(ip_origem, rota, severidade)
                    VALUES (?, ?, ?)
            ''', (ip_origem, rota, severidade, ))
            self.conexao.commit()
            return True
        except Exception as e:
            print(f'Erro ao registar incidente: {e}')
            return False

    def listar_incidentes(self):
        self.cursor.execute('''
            SELECT * FROM incidentes
        ''')
        incidentes = self.cursor.fetchall()
        return incidentes

    def listar_severidade(self, severidade):
        self.cursor.execute('''
            SELECT * FROM incidentes WHERE severidade = ?
        ''', (severidade, ))
        listar_severidade = self.cursor.fetchall()
        if not listar_severidade:
            return False
        else:
            return listar_severidade

    