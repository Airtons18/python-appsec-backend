import secrets
import hashlib
import sqlite3

class CofreBlindadoSalt:

    def __init__(self, caminho_env='.env'):
        info = self.carregar_env(caminho_env)
        self.conexao = sqlite3.connect(info['DB_NOME'])
        self.cursor = self.conexao.cursor()
        self.pepper = info['APP_PEPPER_SECRETO']
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS usuarios(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                login TEXT NOT NULL UNIQUE,
                senha_hash TEXT NOT NULL,
                salt TEXT NOT NULL
            )
        ''')
        self.conexao.commit()

    def carregar_env(self, caminho_env):
        try:
            info = {}
            with open(caminho_env, 'r', encoding='utf-8') as arquivo:
                for dados in arquivo:
                    dados = dados.strip()
                    if dados and not dados.startswith('#'):
                        chave, valor = dados.split('=', 1)
                        info[chave.strip()] = valor.strip()
            return info
        except Exception as e:
            print(f'Erro ao ler .env: {e}')
            return False

    def gerar_hash_seguro(self, senha_pura, salt):
        try:
            senha_segura = senha_pura+self.pepper
            senha_segura = hashlib.pbkdf2_hmac('sha256', senha_segura.encode('utf-8'), salt.encode('utf-8'), 600000).hex()
            return senha_segura
        except Exception as e:
            print(f'Erro ao gerar senha segura: {e}')
            return False

    def cadastrar_usuario(self, login, senha_pura):
        try:
            salt = secrets.token_hex(16)
            senha = self.gerar_hash_seguro(senha_pura, salt)
            if senha is False:
                print(f'Erro ao gerar senha segura!')
                return False
            else:
                self.cursor.execute('''
                    INSERT INTO usuarios(login, senha_hash, salt) VALUES (?, ?, ?)
                ''', (login, senha, salt, ))
                self.conexao.commit()
                print(f'Usuario cadastrado com sucesso!')
                return True
        except Exception as e:
            print(f'Erro ao cadastrar usuario: {e}')
            return False

    def autenticar_usuario(self, login, senha_pura):
        try:
            self.cursor.execute('''
                SELECT salt, senha_hash FROM usuarios WHERE login = ?
            ''', (login, ))
            resultado = self.cursor.fetchone()
            if not resultado:
                print(f'Usuário ou senha estão incorretos!')
                return False
            else:
                salt = resultado[0]
                senha_hash = resultado[1]
                comparacao = self.gerar_hash_seguro(senha_pura, salt)
                if secrets.compare_digest(senha_hash, comparacao) == True:
                    print(f'Usuário AUTENTICADO COM SUCESSO!')
                    return True
                else:
                    print(f'Usuário ou senha não condizem!')
                    return False
        except Exception as e:
            print(f'Erro ao tentar realizar login: {e}')
            return False
            


app = CofreBlindadoSalt()

#app.cadastrar_usuario('airton_1', 'SenhaForte123') # MESMA SENHA
#app.cadastrar_usuario('airton_2', 'SenhaForte123') # ANTI-RAINBOW TABLE

app.autenticar_usuario('airton_1', 'SenhaF')
app.autenticar_usuario('airton_1', 'SenhaForte123')