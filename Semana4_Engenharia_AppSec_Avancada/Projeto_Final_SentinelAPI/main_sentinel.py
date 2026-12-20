# CAPSTONE SENTINEL API — DIA 28 (Sprint 2: Módulo 4/4 — Servidor REST FastAPI + HTTPBearer + RBAC + Lockout + Auditoria)
# Para rodar (dentro desta pasta):
#   uvicorn main_sentinel:app --reload
# Swagger UI: http://127.0.0.1:8000/docs
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from database_soc import BancoSentinelSQL
from auditoria_log import AuditoriaSOC
from auth_jwt import GerenciadorJWTSentinel
from pydantic import BaseModel

banco = BancoSentinelSQL()
auditoria = AuditoriaSOC()
jwt_manager = GerenciadorJWTSentinel()
app = FastAPI(title='SentinelAPI - Plataforma SOC & AppSec')
seguranca = HTTPBearer()

class UsuarioRegistro(BaseModel):
    usuario: str
    senha: str
    perfil: str

class UsuarioLogin(BaseModel):
    usuario: str
    senha: str

class IncidentesInput(BaseModel):
    ip_atacante: str
    rota: str
    severidade: str


def validar_token_ou_401(token):
    payload = jwt_manager.validar_token(token)
    if payload is None:
        auditoria.registrar('WARNING', 'Valida token', 'Erro ao validar o token')
        raise HTTPException(status_code=401, detail='Não autorizado!')
    return payload

@app.get('/')
async def health_check():
    return {'status': 'SentinelAPI [GREEN]Online'}

@app.post('/registrar')
async def cadastrar_usuario(dados: UsuarioRegistro):
    usuario = banco.cadastrar_usuario(dados.usuario, dados.senha, dados.perfil)
    if usuario is True:
        auditoria.registrar('INFO', '/registrar', 'Cadastro de usuário realizado')
        return {'msg': 'Usuário cadastrado com sucesso!'}
    raise HTTPException(status_code=400, detail='Usuário já cadastrado!')

@app.post('/login')
async def autenticar_usuario(dados: UsuarioLogin):
    usuario = banco.autenticar_usuario(dados.usuario, dados.senha)
    if usuario == 'BLOQUEADO':
        auditoria.registrar('CRITICAL', '/login', f'Falha na autenticação usuário bloqueado.')
        raise HTTPException(status_code=423, detail='Sua conta foi bloqueada! para sua segurança')
    elif not usuario:
        auditoria.registrar('WARNING', '/login', 'Falha na autenticação usuário não autorizado.')
        raise HTTPException(status_code=401, detail='Não autorizado!')
    elif usuario:
        token = jwt_manager.gerar_token(usuario['id'], usuario['usuario'], usuario['perfil'])
        auditoria.registrar('INFO', '/login', 'Usuário autenticado com sucesso.')
        return {'access_token': token, 'token_type': 'bearer'}

@app.post('/incidentes')
async def criar_incidente(dados: IncidentesInput, credenciais: HTTPAuthorizationCredentials = Depends(seguranca)):
    payload = validar_token_ou_401(credenciais.credentials)
    if payload['id_usuario']:
        if banco.registrar_incidentes(payload['id_usuario'], dados.ip_atacante, dados.rota, dados.severidade):
            
            if dados.severidade.upper() == 'CRITICAL':
                auditoria.registrar('CRITICAL', 'Criar incidente', f'Incidente {dados.rota}, (IP: {dados.ip_atacante})')
                
            else:
                auditoria.registrar('WARNING', 'Criar incidente', f'{dados.rota}')
        return {'message': 'Incidente registrado com sucesso!'}
    raise HTTPException(status_code=400)

@app.get('/incidentes')
async def listar_incidentes(credenciais: HTTPAuthorizationCredentials = Depends(seguranca)):
    payload = validar_token_ou_401(credenciais.credentials)
    if payload:
        return banco.listar_incidentes_com_responsavel()

@app.put('/incidentes/{id_incidente}/mitigar')
async def mitigar_incidente(id_incidente: int, credenciais: HTTPAuthorizationCredentials = Depends(seguranca)):
    payload = validar_token_ou_401(credenciais.credentials)
    if payload:
        buscar = banco.buscar_incidentes_por_id(id_incidente)
        if not buscar:
            raise HTTPException(status_code=404)

        if payload['perfil'] != 'ADMIN' and payload['id_usuario'] != buscar['id_responsavel']:
            auditoria.registrar('CRITICAL', 'BOLA/IDOR', f'Usuario:{payload['id_usuario']} tentando acessar:{buscar['id_responsavel']}')
            raise HTTPException(status_code=403)
        
        if banco.mitigar_incidentes(id_incidente):
            auditoria.registrar('INFO', 'Atualizando Incidente', f'Atualizando status do incidente id: {id_incidente}')
            return {'message': 'Incidente mitigado com sucesso!'}

        raise HTTPException(status_code=404)

@app.put('/admin/desbloquear/{usuario}')
async def desbloquear_usuario(usuario: str, credenciais: HTTPAuthorizationCredentials = Depends(seguranca)):
    payload = validar_token_ou_401(credenciais.credentials)
    if payload['perfil'] != 'ADMIN':
        auditoria.registrar('CRITICAL', 'Admin desbloquear', f'Tentativa de acesso a pagina admin usuario:{payload['sub']}')
        raise HTTPException(status_code=403, detail='Usuário não autorizado!')
    if banco.desbloquear_usuario(usuario):
        auditoria.registrar('WARNING', 'Desbloqueio' , f'Admin {payload['sub']}')
        return {'message': f'Usuário: {usuario} DESBLOQUEADO'}
    raise HTTPException(status_code=404)

@app.get('/admin/metricas')
async def metricas(credenciais: HTTPAuthorizationCredentials = Depends(seguranca)):
    payload = validar_token_ou_401(credenciais.credentials)
    if payload['perfil'] != 'ADMIN':
        auditoria.registrar('CRITICAL', 'metricas', f'Area nao permitida usuario: {payload['sub']}')
        raise HTTPException(status_code=403)
    return banco.obter_metricas_soc()