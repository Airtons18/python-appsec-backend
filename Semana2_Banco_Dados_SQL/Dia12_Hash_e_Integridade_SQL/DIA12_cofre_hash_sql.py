import sqlite3
import hashlib

class CofreCredenciaisSQL():
    def __init__(self):
        self.conexao = sqlite3.connect("iam_seguranca.db")
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS credenciais(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                login TEXT NOT NULL UNIQUE,
                senha_hash TEXT NOT NULL,
                perfil TEXT NOT NULL
            )
        ''')
        self.conexao.commit()

    def gerar_hash(self, senha):
        criptografia = hashlib.sha256(senha.encode('utf-8')).hexdigest()
        return criptografia

    def registrar_usuario(self, login, senha_pura, perfil):
        senha_segura = self.gerar_hash(senha_pura)
        try:
            self.cursor.execute('''
                INSERT INTO credenciais(login, senha_hash, perfil) VALUES (?, ?, ?)
            ''', (login, senha_segura, perfil, ))
            self.conexao.commit()
            print(f'Usuario Cadastrado!')
            return True
        except Exception as e:
            print(f'{e} Algum erro ao registrar usuario!')
            return False

    def autenticar_usuario(self, login, senha):
        senha_segura = self.gerar_hash(senha)
        self.cursor.execute('''
            SELECT * FROM credenciais WHERE login = ? AND senha_hash = ?
        ''', (login, senha_segura, ))
        logado = self.cursor.fetchone()
        if logado is not None:
            print('LOGIN APROVADO!')
            print(f'Login: {logado[1]} e perfil: {logado[3]}')
            return True
        else:
            print(f'ACESSO NEGADO!: Usuário ou senha inválidos!')
            return False

    def alterar_senha(self, login, senha_atual, nova_senha):
        if self.autenticar_usuario(login, senha_atual) is True:
            nova_senha = self.gerar_hash(nova_senha)
            self.cursor.execute('''
                UPDATE credenciais SET senha_hash = ?
                WHERE login = ?
            ''',(nova_senha, login, ))
            self.conexao.commit()
            print(f'Senha atualizada.!')
            return True
        else:
            print(f'Login ou Senha inválidos!')
            return False

app = CofreCredenciaisSQL()

app.registrar_usuario('airton_root', 'admin', 'ADMIN')
# ERERO DE REGISTRO DUPLO
app.registrar_usuario('airton_root', 'admin', 'ADMIN')
app.autenticar_usuario('airton_root', 'admin')
# UPDATE SENHA 
print(80*'=')
app.alterar_senha('airton_root', 'admin2', 'admin2')
app.alterar_senha('airton_root', 'admin', 'admin2')
app.autenticar_usuario('airton_root', 'admin2')