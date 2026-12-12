from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from DIA19_api_siem import RepositorioSIEM

class IncidenteInput(BaseModel):
    ip_origem: str
    rota: str
    severidade: str

app = FastAPI()
banco = RepositorioSIEM()

@app.get('/')
async def itsOn():
    return {'message': 'API ONLINE !!!!'}

@app.post('/incidentes')
async def registrar_incidente(dados: IncidenteInput):
    incidente = banco.registrar_incidente(dados.ip_origem, dados.rota, dados.severidade)
    if incidente is True:
        return {'message': 'Incidente cadastrado com sucesso!'}
    else:
        raise HTTPException(status_code=400, detail='Erro ao cadastrar incidente!')

@app.get('/incidentes')
async def listar_incidentes():
    incidentes = banco.listar_incidentes()
    if not incidentes:
        raise HTTPException(status_code=404, detail='Incidentes não encontrados!')
    else:
        return incidentes


@app.get('/incidentes/{severidade}')
async def buscar_severidade(severidade: str):   
    busca_severidade = banco.listar_severidade(severidade)
    if busca_severidade is False:
        raise HTTPException(status_code=404, detail='Não encontrado ou está inválido!')
    else:
        return busca_severidade

