# CAPSTONE SENTINEL API — DIA 27 (Sprint 1: Módulo 2/2 — Banco Relacional SQLite + PBKDF2 Salt/Pepper + Account Lockout)
# Escreva sua classe BancoSentinelSQL 100% na mão abaixo:
import sqlite3
import hashlib
import secrets

class BancoSentinelSQL():

    def carregar_env(self, caminho_env):
        try:
            with open(caminho_env, 'r', encoding='utf-8') as arquivo:
                info = {}
                for linha in arquivo:
                    linha = linha.strip()
                    if linha and not linha.startswith('#'):
                        chave, valor = linha.split('=', 1)
                        info[chave] = valor
                return info
        except Exception as e:
            print(f'Erro ao carregar o env: {e}')
            return False

    def __init__(self, caminho_env='.env'):
        info = self.carregar_env('.env')
        self.pepper = info['APP_PEPPER_SECRETO']
        self.secret_key = info['JWT_SECRET_KEY']
        self.algoritimo = info['JWT_ALGORITHM']
        self.db_nome = info['DB_NOME']
        self.conexao = sqlite3.connect(self.db_nome, check_same_thread=False)
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS usuarios(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario TEXT NOT NULL UNIQUE,
                senha_hash TEXT NOT NULL,
                perfil TEXT NOT NULL,
                salt TEXT NOT NULL,
                tentativas_falhas INTEGER NOT NULL,
                bloqueado INTEGER NOT NULL
            )
        ''')
        self.conexao.commit()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS incidentes(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                id_responsavel INTEGER,
                ip_atacante TEXT NOT NULL,
                rota TEXT NOT NULL,
                severidade TEXT NOT NULL,
                status TEXT NOT NULL,
                FOREIGN KEY (id_responsavel) REFERENCES usuarios(id) ON DELETE CASCADE
            )
        ''')
        self.conexao.commit()

    def gerar_hash(self, senha_pura, salt):
        try:
            senha_segura = senha_pura + self.pepper
            senha_segura = hashlib.pbkdf2_hmac('sha256', senha_segura.encode('utf-8'), salt.encode('utf-8'), 600000).hex()
            return senha_segura
        except Exception as e:
            print(f'Erro ao gerar HASH in HASH: {e}')
            return False

    def cadastrar_usuario(self, usuario, senha_pura, perfil):
        salt = secrets.token_hex(16)
        senha_segura = self.gerar_hash(senha_pura, salt)
        try:
            self.cursor.execute('''
                INSERT INTO usuarios(usuario, senha_hash, perfil, salt,
                tentativas_falhas, bloqueado) VALUES (?, ?, ?, ?, ?, ?)
            ''', (usuario, senha_segura, perfil, salt, 0, 0, ))
            self.conexao.commit()
            return True
        except Exception as e:
            print('Já existe usuário com este nome!')
            return False

    def autenticar_usuario(self, usuario, senha_pura):
        try:
            self.cursor.execute('''
                SELECT id, senha_hash, perfil, salt, tentativas_falhas, bloqueado
                FROM usuarios WHERE usuario = ?
            ''', (usuario, ))
            result = self.cursor.fetchone()
        except Exception as e:
            print(f'Erro usuário ou senha inválida.')
            return False

        if not result:
            print(f'Erro usuário ou senha inválida.')
            return None

        id, senha_hash, perfil, salt, tentativas_falhas, bloqueado = result

        if bloqueado == 1:
            return 'BLOQUEADO'

        compara = self.gerar_hash(senha_pura, salt)
        if secrets.compare_digest(senha_hash, compara):
            self.cursor.execute('''
                UPDATE usuarios SET tentativas_falhas = 0 WHERE usuario = ?
            ''', (usuario, ))
            self.conexao.commit()
            return {'id': id, 'usuario': usuario, 'perfil': perfil}

        tentativas_falhas += 1
        if tentativas_falhas > 2:
            self.cursor.execute('''
                UPDATE usuarios SET bloqueado = 1, tentativas_falhas = ? WHERE usuario = ?
            ''', (tentativas_falhas, usuario, ))
            self.conexao.commit()
            return None
        else:
            self.cursor.execute('''
                UPDATE usuarios SET tentativas_falhas = ? WHERE usuario = ?
            ''', (tentativas_falhas, usuario, ))
            self.conexao.commit()
            return None

    def desbloquear_usuario(self, usuario):
        try:
            self.cursor.execute('''
                UPDATE usuarios SET bloqueado = 0, tentativas_falhas = 0
                WHERE usuario = ?
            ''', (usuario, ))
            if self.cursor.rowcount > 0:
                self.conexao.commit()
                return True
            
            return False
        except Exception as e:
            print(f'Erro ao desbloquear usuario: {e}')
            return False

    def registrar_incidentes(self, id_responsavel, ip_atacante, rota, severidade):
        try:
            self.cursor.execute('''
                INSERT INTO incidentes(id_responsavel, ip_atacante, rota, severidade,
                status) VALUES (?, ?, ?, ?, ?)
            ''', (id_responsavel, ip_atacante, rota, severidade, 'ABERTO', ))
            self.conexao.commit()
            return True
        except Exception as e:
            print(f'Erro ao registrar incidentes: {e}')
            return False

    def listar_incidentes_com_responsavel(self):
        try:
            #(incidentes.id, usuarios.usuario, incidentes.ip_atacante, incidentes.rota, 
            # incidentes.severidade, incidentes.status)
            self.cursor.execute('''
                SELECT incidentes.id, usuarios.usuario, incidentes.ip_atacante,
                incidentes.rota, incidentes.severidade, incidentes.status
                FROM incidentes
                INNER JOIN usuarios ON incidentes.id_responsavel = usuarios.id
            ''')
            resul = self.cursor.fetchall()
            return resul
        except Exception as e:
            print(f'Erro ao listrar incidentes com responsavel: {e}')
            return False

    def mitigar_incidentes(self, id_incidente):
        try:
            self.cursor.execute('''
                UPDATE incidentes SET status = 'MITIGADO' WHERE id = ? AND status = 'ABERTO'
            ''', (id_incidente, ))
            if self.cursor.rowcount > 0:
                self.conexao.commit()
                return True
            
            return False
        except Exception as e:
            print(f'Erro ao mitigar incidente: {e}')
            return False

    def buscar_incidentes_por_id(self, id_incidente):
        try:
            self.cursor.execute('''
                SELECT id_responsavel, status  FROM incidentes WHERE id = ?
            ''', (id_incidente, ))
            resultado = self.cursor.fetchone()
        except Exception as e:
            print(f'Erro ao buscar inicidente por id {e}')
            return False
        if resultado:
            id_responsavel, status = resultado
            return {
                'id_responsavel': id_responsavel, 
                'status': status
                }
       
        return None

    def obter_metricas_soc(self):
        self.cursor.execute('''
            SELECT severidade, COUNT(*) FROM incidentes 
            GROUP BY severidade
        ''')
        r_severidade = self.cursor.fetchall()
        self.cursor.execute('''
            SELECT status, COUNT(*) FROM incidentes 
            GROUP BY status
        ''')
        r_status = self.cursor.fetchall()
        self.cursor.execute('''
            SELECT COUNT(*) FROM usuarios 
            WHERE bloqueado = 1
        ''')
        r_bloq = self.cursor.fetchone()[0]
        resultados = {
            'por_severidade': r_severidade,
            'por_status': r_status,
            'usuarios_bloqueados': r_bloq
        }
        return resultados

if __name__ == '__main__':
    app = BancoSentinelSQL()

    app.cadastrar_usuario('Airton', 'Senha123', perfil='ADMIN')

    app.autenticar_usuario('Airton', 'Senha12') #SENHA ERRADA.
    app.autenticar_usuario('Airton', 'Senha12') #SENHA ERRADA.
    app.autenticar_usuario('Airton', 'Senha12') #SENHA ERRADA.

    app.desbloquear_usuario(usuario='Airtonn') #ERRADO
    app.desbloquear_usuario(usuario='Airton')
    app.autenticar_usuario('Airton', 'Senha123')

    app.registrar_incidentes(1, ip_atacante='192.168.1.10', rota='/.env', severidade='CRITICO')

    app.listar_incidentes_com_responsavel()

    app.mitigar_incidentes(id_incidente=1)
