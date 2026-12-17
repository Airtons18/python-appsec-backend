import sqlite3
import jwt
from datetime import datetime ,timezone, timedelta
import hashlib
import secrets

class SistemaAuthJWT:
    def carrega_env(self, caminho_env):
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
            print(f'Erro ao carregar env: {e}')
            return False

    def __init__(self, caminho_env='.env'):
        info = self.carrega_env('.env')
        self.pepper = info['APP_PEPPER_SECRETO']
        self.secret_key = info['JWT_SECRET_KEY']
        self.algoritimo = info['JWT_ALGORITHM']
        self.conexao = sqlite3.connect(info['DB_NOME'], check_same_thread=False)
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS usuarios_api(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario TEXT NOT NULL UNIQUE,
                senha_hash TEXT NOT NULL,
                perfil TEXT NOT NULL,
                salt TEXT NOT NULL
            )
        ''')
        self.conexao.commit()

    def gerar_hash(self, senha, salt):
        try:
            senha = senha + self.pepper
            senha_segura = hashlib.pbkdf2_hmac('sha256', senha.encode('utf-8'), salt.encode('utf-8'), 600000).hex()
            return senha_segura
        except Exception as e:
            print(f'Erro ao criptografar a senha: {e}')
            return False

    def cadastrar_usuario(self, usuario, senha, perfil):
        salt = secrets.token_hex(16)
        senha_segura = self.gerar_hash(senha, salt)
        try:
            self.cursor.execute('''
                INSERT INTO usuarios_api(usuario, senha_hash, perfil, salt) VALUES (?, ?, ?, ?)
            ''', (usuario, senha_segura, perfil, salt, ))
            self.conexao.commit()
            print(f'Usuário Cadastrado com Sucesso!')
            return True
        except Exception as e:
            print(f'Erro ao cadastrar usuário: {e}')
            return False

    def autenticar_e_gerar_jwt(self, usuario, senha_pura):
        try:
            self.cursor.execute('''
                SELECT senha_hash, perfil, salt FROM usuarios_api WHERE usuario = ?
            ''', (usuario, ))
            resultado = self.cursor.fetchone()
        except Exception as e:
            print(f'Erro ao logar: {e}')
            return False

        if not resultado:
            print(f'Usuario ou senha estão incorretos!')
            return False

        senha_hash = resultado[0]
        perfil = resultado[1]
        salt = resultado[2]

        senha_segura = self.gerar_hash(senha_pura, salt)
        if secrets.compare_digest(senha_hash, senha_segura):
            print(f'Usuario AUTENTICADO COM SUCESSO!')
            payload = {
                'sub': usuario,
                'perfil': perfil,
                'iat': datetime.now(timezone.utc),
                'exp': datetime.now(timezone.utc) + timedelta(minutes=15)
            }
            encode = jwt.encode(payload=payload, key=self.secret_key, algorithm=self.algoritimo)
            return encode
        print(f'Senha ou Usuario invalido!')
        return False

    def validar_jwt(self, token):
        try:
            decode = jwt.decode(token, key=self.secret_key, algorithms=[self.algoritimo])
        except jwt.ExpiredSignatureError:
            print(f'[BLOQUEADO] Token EXPIRADO!')
            return None
        except jwt.InvalidTokenError:
            print(f'[CRITICO] Token ADULTERADO!')
            return None
        print(f'Token VALIDADO COM SUCESSO!')
        return decode
        