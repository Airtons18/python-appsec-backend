import sqlite3
import hashlib

class CofreLockoutSQL():
    def __init__(self):
        self.conexao = sqlite3.connect('cofre_lockout.db')
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS usuarios_cofre(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                login TEXT NOT NULL UNIQUE,
                senha_hash TEXT NOT NULL,
                tentativas_falhas INTEGER NOT NULL,
                bloqueado INTEGER NOT NULL
            )
        ''')
        self.conexao.commit()

    def gerar_hash(self, senha):
        senha = hashlib.sha256(senha.encode('utf-8')).hexdigest()
        return senha

    def registrar_usuario(self, login, senha):
        senha = self.gerar_hash(senha)
        try:
            self.cursor.execute('''
                INSERT INTO usuarios_cofre(login, senha_hash, tentativas_falhas,
                bloqueado) VALUES (?, ?, 0, 0)
            ''', (login, senha, ))
            self.conexao.commit()
            print(f'Cadastro realizado com SUCESSO!')
            return True
        except Exception as e:
            print(f'Erro ao cadastrar usuario. {e}')
            return False

    def tentar_login_sql(self, login, senha_digitada):
        senha_digitada = self.gerar_hash(senha_digitada)
        self.cursor.execute('''
            SELECT senha_hash, tentativas_falhas, bloqueado FROM usuarios_cofre
            WHERE login = ?
        ''', (login, ))
        logado = self.cursor.fetchone()
        if logado is None:
            print(f'Usuário não encontrado!.')
            return False
        else:
            if logado[2] == 1:
                print(f'CONTA BLOQUEADA NO BANCO DE DADOS!')
                return False
            elif logado[0] == senha_digitada:
                self.cursor.execute('''
                    UPDATE usuarios_cofre SET tentativas_falhas = 0
                    WHERE login = ?
                ''', (login, ))
                self.conexao.commit()
                print(f'LOGIN APROVADO!')
                return True
            else:
                nova_falha = logado[1]+1
                if nova_falha < 3:
                    self.cursor.execute('''
                        UPDATE usuarios_cofre SET tentativas_falhas = ?
                        WHERE login = ?
                    ''', (nova_falha, login, ))
                    self.conexao.commit()
                    print(f'SENHA INCORRETA! Tentativas no banco {nova_falha}')
                else:
                    self.cursor.execute('''
                        UPDATE usuarios_cofre SET tentativas_falhas = ?,
                        bloqueado = 1 WHERE login = ?
                    ''', (nova_falha, login, ))
                    self.conexao.commit()

    def listar_contas_bloqueadas(self):
        self.cursor.execute('''
            SELECT login, tentativas_falhas FROM usuarios_cofre 
            WHERE bloqueado = 1
        ''')
        listar_bloqueados = self.cursor.fetchall()
        print(f'Usuarios BLOQUEADOS: {listar_bloqueados}')
        return listar_bloqueados

    def desbloquear_usuario_admin(self, login_bloqueado):
        self.cursor.execute('''
            UPDATE usuarios_cofre SET bloqueado = 0, tentativas_falhas = 0
            WHERE login= ?
        ''', (login_bloqueado, ))
        self.conexao.commit()
        print(f'Usuario Desbloqueado com Sucesso!')

app = CofreLockoutSQL()
# Cria duas contas.
app.registrar_usuario('airton_admin', 'Segredo@123')
app.registrar_usuario('invasor_alvo', 'Cofre@999')
# Bloqueia 1 conta.
app.tentar_login_sql('invasor_alvo', 'errada')
app.tentar_login_sql('invasor_alvo', 'errada')
app.tentar_login_sql('invasor_alvo', 'errada')
# Confirma se a conta foi bloqueada.
app.tentar_login_sql('invasor_alvo', 'Cofre@999')
# Retorna contas bloqueadas.
app.listar_contas_bloqueadas()
app.desbloquear_usuario_admin('invasor_alvo')