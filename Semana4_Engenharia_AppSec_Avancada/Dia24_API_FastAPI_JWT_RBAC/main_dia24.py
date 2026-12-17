from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from seguranca_dia24 import SistemaAuthJWT

app = FastAPI()
seguranca = HTTPBearer()
auth = SistemaAuthJWT()

class RegistroInput(BaseModel):
    usuario: str
    senha: str
    perfil: str

class LoginInput(BaseModel):
    usuario: str
    senha: str

def extrair_e_validar_bearrer(authorization):
    if not authorization:
        raise HTTPException(status_code=401, detail='Não Autorizado!!')
    token = authorization.replace('Bearer ', '').strip()
    payload = auth.validar_jwt(token)
    if payload is None:
        raise HTTPException(status_code=401, detail="Não Autorizado!!")
    return payload

@app.post('/registrar')
async def cadastrar_usuario(dados: RegistroInput):
    usuario = auth.cadastrar_usuario(dados.usuario, dados.senha, dados.perfil)
    if usuario is False:
        raise HTTPException(status_code=400, detail="Erro ao cadastrar usuário!")

    return {'message': 'Cadastro realizado com SUCESSO!'}

@app.post('/login')
async def autenticar_usuario(dados: LoginInput):
    token = auth.autenticar_e_gerar_jwt(dados.usuario, dados.senha)
    if not token:
        raise HTTPException(status_code=401, detail="Erro ao Autenticar Usuário!!")
    return {'access_token': token, 'token_type': 'bearer'}

@app.get('/painel-usuario')
async def validar(credenciais: HTTPAuthorizationCredentials  = Depends(seguranca)):
    dados = extrair_e_validar_bearrer(credenciais.credentials)
    if not dados:
        raise HTTPException(status_code=403, detail='Erro ao validar')
    return dados

@app.get('/painel-admin')
async def validar2(credenciais: HTTPAuthorizationCredentials  = Depends(seguranca)):
    dados = extrair_e_validar_bearrer(credenciais.credentials)
    if dados['perfil'] != 'ADMIN':
        raise HTTPException(status_code=403, detail='Nao autorizado')
    
    return {'message': 'Acesso Liberado para o ADMIN'}



