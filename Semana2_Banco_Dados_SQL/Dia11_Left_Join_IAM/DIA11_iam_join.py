import sqlite3

class AuditoriaIAM:
    def __init__(self):
        self.conexao = sqlite3.connect('iam_seguranca.db')
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS usuarios(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                login TEXT NOT NULL,
                departamento TEXT NOT NULL
            )
        ''')
        self.conexao.commit()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS logs_acesso(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                id_usuario INTEGER NOT NULL,
                ip TEXT NOT NULL,
                status TEXT NOT NULL
            )
        ''')
        self.conexao.commit()

    def cadastrar_usuario(self, login, departamento):
        self.cursor.execute('''
            INSERT INTO usuarios(login, departamento) VALUES(?, ?)
        ''', (login, departamento, ))
        self.conexao.commit()

    def registrar_acesso(self, id_usuario, ip, status):
        self.cursor.execute('''
            INSERT INTO logs_acesso(id_usuario, ip, status) VALUES (?, ?, ?)
        ''', (id_usuario, ip, status, ))
        self.conexao.commit()

    def listar_falhas_com_usuario(self):
        self.cursor.execute('''
            SELECT usuarios.id, usuarios.login, logs_acesso.id_usuario,
            logs_acesso.status
            FROM usuarios
            INNER JOIN logs_acesso ON logs_acesso.id_usuario = usuarios.id
            WHERE logs_acesso.status = 'FALHA'
        ''')
        lista_falhas = self.cursor.fetchall()
        print(lista_falhas)
        return lista_falhas

    def detectar_contas_fastasmas(self):
        self.cursor.execute('''
            SELECT usuarios.id, usuarios.login, usuarios.departamento
            FROM usuarios
            LEFT JOIN logs_acesso ON logs_acesso.id_usuario = usuarios.id
            WHERE logs_acesso.id IS NULL
        ''')
        det_contas = self.cursor.fetchall()
        print(det_contas)
        return det_contas

    def ranking_falhas_por_usuario(self):
        self.cursor.execute('''
            SELECT usuarios.login, usuarios.departamento, COUNT(*) as 
            total_falhas
                FROM usuarios
                INNER JOIN logs_acesso ON logs_acesso.id_usuario = usuarios.id
                WHERE logs_acesso.status = 'FALHA'
                GROUP BY usuarios.login
        ''')
        rank_falhas = self.cursor.fetchall()
        print(rank_falhas)
        return rank_falhas

    def remover_usuario_por_id(self, id_usuario):
        self.cursor.execute('''
            DELETE FROM usuarios WHERE id = ?
        ''', (id_usuario, ))
        self.conexao.commit()
        print(f'Usuario {id_usuario} foi removido!')

    def relatorio_acessos_por_departamento(self, nome_departamento):
        self.cursor.execute('''
            SELECT usuarios.login, usuarios.departamento
            FROM logs_acesso
            INNER JOIN usuarios ON logs_acesso.id_usuario = usuarios.id
            WHERE usuarios.departamento = ?
        ''', (nome_departamento, ))
        rel_acesso_depart = self.cursor.fetchall()
        print(rel_acesso_depart)
        return rel_acesso_depart
    
aud = AuditoriaIAM()
aud.cadastrar_usuario('airton_sec', 'Seguranca')
aud.cadastrar_usuario('maria_rh', 'Recursos Humanos')
aud.cadastrar_usuario('ex_estagiario_2026', 'TI')

aud.registrar_acesso(1, '10.0.0.10', 'SUCESSO')
aud.registrar_acesso(2, '45.33.32.156', 'FALHA')
aud.registrar_acesso(2, '45.33.32.156', 'FALHA')

aud.listar_falhas_com_usuario()
aud.detectar_contas_fastasmas()

aud.ranking_falhas_por_usuario()
aud.remover_usuario_por_id(3)
aud.detectar_contas_fastasmas()

aud.relatorio_acessos_por_departamento('Recursos Humanos')