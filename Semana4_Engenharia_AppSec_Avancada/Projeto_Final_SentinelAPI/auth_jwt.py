# CAPSTONE SENTINEL API — DIA 28 (Sprint 2: Módulo 3/4 — Emissão e Validação JWT com chave 32+ bytes do .env)
# Escreva sua classe GerenciadorJWTSentinel 100% na mão abaixo:
from datetime import datetime, timezone, timedelta
import jwt

class GerenciadorJWTSentinel:

    def carregar_env(self, caminho_env):
        try:
            info = {}
            with open(caminho_env, 'r', encoding='utf-8') as arquivo:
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
        info = self.carregar_env('.env')
        self.secret_key = info['JWT_SECRET_KEY']
        self.algoritimo = info['JWT_ALGORITHM']

    def gerar_token(self, id_usuario, usuario, perfil):
        payload = {
            'id_usuario': id_usuario,
            'sub': usuario,
            'perfil': perfil,
            'iat': datetime.now(timezone.utc),
            'exp': datetime.now(timezone.utc) + timedelta(minutes=30)
        }
        encode = jwt.encode(payload, self.secret_key, algorithm=self.algoritimo)
        return encode

    def validar_token(self, token):
        try:
            decode = jwt.decode(token, key=self.secret_key, algorithms=[self.algoritimo])
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None

        return decode