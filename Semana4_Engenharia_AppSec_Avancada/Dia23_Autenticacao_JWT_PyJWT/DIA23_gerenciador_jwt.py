from datetime import datetime, timezone, timedelta
import jwt
import time

class GerenciadorJWT:
    def carregar_env(self, caminho_env):
        try:
            with open(caminho_env, 'r', encoding='utf-8') as arquivo:
                info = {}
                for dados in arquivo:
                    dados = dados.strip()
                    if dados and not dados.startswith('#'):
                        chave, valor = dados.split('=', 1)
                        info[chave] = valor
                return info
        except Exception as e:
            print(f'Erro ao carregar env: {e}')
            return False

    def __init__(self, caminho_env='.env'):
        info = self.carregar_env('.env')
        self.pepper = info['JWT_SECRET_KEY']
        self.algoritimo = info['JWT_ALGORITHM']

    def gerar_token(self, usuario, perfil, validade_segundos=60):
        payload = {
            'sub': usuario,
            'perfil': perfil,
            'iat': datetime.now(timezone.utc),
            'exp': datetime.now(timezone.utc) + timedelta(seconds=validade_segundos)
        }
        encoded = jwt.encode(payload, self.pepper, algorithm=self.algoritimo)
        return encoded

    def validar_token(self, token):
        try:
            decoded = jwt.decode(token, self.pepper, algorithms=self.algoritimo)
        except jwt.ExpiredSignatureError:
            print(f'[BLOQUEADO] Token EXPIRADO!')
            return None
        except jwt.InvalidTokenError:
            print('[ALERTA CRITICO] Token ADULTERADO OU ASSINATURA INVALIDA!')
            return None
        print(f'Usuario: {decoded['sub']} e perfil: {decoded['perfil']}')
        return decoded

app = GerenciadorJWT()

token = app.gerar_token('airton_admin', 'ADMIN', validade_segundos=30)
app.validar_token(token)
token = app.gerar_token('airton_admin', 'ADMIN', validade_segundos=2)
time.sleep(3)
app.validar_token(token)
app.validar_token('CHAVE-DO-HACKER')
