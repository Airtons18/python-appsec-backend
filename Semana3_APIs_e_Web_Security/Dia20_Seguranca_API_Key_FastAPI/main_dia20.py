from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel
from repositorio_dia20 import RepositorioAlertas


app = FastAPI()
banco = RepositorioAlertas()

API_KEY_SECRETA = 'SOC-SUPER-KEY-2026'

class AlertaInput(BaseModel):
    ip_origem: str
    descricao: str


def verificar_api_key(x_api_key):
    if x_api_key == API_KEY_SECRETA:
        return True
    else:
        raise HTTPException(status_code=401, detail='NÃO AUTORIZADO !')


@app.get('/')
async def ItsON():
    return {'status': 'ON'}

@app.post('/alertas')
async def criar_alerta(dados: AlertaInput, x_api_key: str = Header(default=None)):
    token = verificar_api_key(x_api_key)
    if token is True:
        alerta = banco.criar_alerta(dados.ip_origem, dados.descricao)
        if alerta is True:
            return {'message': 'Alerta criado com Sucesso!'}
        else:
            raise HTTPException(status_code=400, detail='Erro ao criar alerta!')
    else:
        raise token

@app.get('/alertas')
async def listar_alertas(x_api_key: str = Header(default=None)):
    token = verificar_api_key(x_api_key)
    if token is True:
        alertas = banco.listar_alertas()
        if not alertas:
            raise HTTPException(status_code=404, detail='Nenhum alerta encontrado!')
        else:
            return alertas
    else:
        raise token

@app.put('/alertas/{id_alerta}/resolver')
async def fechar_alerta(id_alerta: int, x_api_key: str = Header(default=None)):
    token = verificar_api_key(x_api_key)
    if token is True:
        alerta = banco.fechar_alerta(id_alerta)
        if alerta is True:
            return {'message': 'Alerta fechado com Sucesso!'}
        else:
            raise HTTPException(status_code=404, detail='Alerta não encontrado ou não está aberto.')
    else:
        raise token

@app.delete('/alertas/{id_alerta}')
async def deletar_alerta(id_alerta: int, x_api_key: str = Header(default=None)):
    token = verificar_api_key(x_api_key)
    if token is True:
        alerta = banco.deletar_alerta(id_alerta)
        if alerta is True:
            return {'message': 'Alerta deletado com sucesso!'}
        else:
            raise HTTPException(status_code=404, detail='Alerta nao existe ou nao encontrado!')
    else:
        raise token