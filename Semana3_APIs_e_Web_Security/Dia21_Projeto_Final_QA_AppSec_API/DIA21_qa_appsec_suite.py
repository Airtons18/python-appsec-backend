import requests
import json

class SuiteTestesAppSec:
    def __init__(self, url_base, api_key_valida):
        self.url_base = url_base
        self.api_key_valida = api_key_valida
        self.resultados = []
        self.passaram = 0
        self.falharam = 0
        self.headers_auth = {'x-api-key': self.api_key_valida}

    def registrar_resultado(self, nome_teste, status_esperado, status_recebido):
        try:
            if status_esperado == status_recebido:
                self.resultados.append({'nome_teste': nome_teste,
                                        'status_esperado': status_esperado,
                                        'status_recebido': status_recebido,
                                        'resultado': 'PASS'})
                self.passaram += 1
                print(f'[PASS]: {nome_teste} status: {status_esperado}')
                return True
            else:
                self.resultados.append({'nome_teste': nome_teste,
                                        'status_esperado': status_esperado,
                                        'status_recebido': status_recebido,
                                        'resultado': 'FAIL'})
                self.falharam += 1
                print(f'[FAIL]: {nome_teste} status: {status_recebido}')
                return False
        except Exception as e:
            print(f'Erro ao registrar resultado. argumentos invalidos!')
            return False

    def health_check(self):
        try:
            #Teste 1
            r = requests.get(self.url_base+'/')
            print(f'# TESTE 1: {r.status_code}')
            self.registrar_resultado('Health Check Público', 200, r.status_code)
            return True
        except Exception as e:
            print(f'Erro ao realizar Teste#1: {e}')
            return False

    def invasao_SEM_API(self):
        try:
            # Teste 2
            r = requests.get(self.url_base+'/alertas')
            print(f'# TESTE 2: {r.status_code}')
            self.registrar_resultado('AppSec: Invasão SEM API Key', 401, r.status_code)
            return True
        except Exception as e:
            print(f'Erro ao realizar Teste#2: {e}')
            return False

    def invasao_COM_API_falsa(self):
        try:
            # Teste 3
            r = requests.post(self.url_base+'/alertas', headers={'x-api-key': '123'}, json={'ip_origem': '8.8.8.8', 'descricao': 'TESTE 3'})
            print(f'# TESTE 3: {r.status_code}')
            self.registrar_resultado('AppSec: Invasão com API Key FALSA', 401, r.status_code)
            return True
        except Exception as e:
            print(f'Erro ao realizar Teste#3: {e}')
            return False

    def qa_fuzzing_quebrado(self):
        try:
            # Teste 4
            r = requests.post(self.url_base+'/alertas', headers=self.headers_auth, json={'ip_origem': '1.2.3.4'})
            print(f'# TESTE 4: {r.status_code}')
            self.registrar_resultado('QA/Fuzzing: headers_auth Quebrado com Chave Válida', 422, r.status_code)
            return True
        except Exception as e:
            print(f'Erro ao realizar Teste#4: {e}')
            return False

    def fluxo_autorizado_POST(self):
        try:
            # Teste 5
            r = requests.post(self.url_base+'/alertas', headers=self.headers_auth, json={'ip_origem': '185.220.101.99', 'descricao':'Teste Automatizado QA AppSec'})
            print(f'# TESTE POST 5: {r.status_code}')
            self.registrar_resultado('Fluxo Autorizado Completo POST', 200, r.status_code)
            return True
        except Exception as e:
            print(f'Erro ao realizar Teste#5: {e}')
            return False

    def fluxo_autorizado_GET(self):
        try:
            # Teste 5 parte 2
            r = requests.get(self.url_base+'/alertas', headers=self.headers_auth)
            procurar = r.json()
            encontrou = False
            for alerta in procurar:
                if '185.220.101.99' in alerta:
                    encontrou = True
                    break
            if encontrou is True:
                print(f'# TESTE GET 6: {r.json()}')
                self.registrar_resultado('Fluxo Autorizado Completo GET', 200, r.status_code)
                return True
            else:
                print(f'IP NÃO ENCONTRADO! TESTE 6 GET')
                return False
        except Exception as e:
            print(f'Erro ao realizar o Teste#6: {e}')
            
    def erro_semantico(self):
        try:
            # Teste 6
            r = requests.delete(self.url_base+'/alertas/999999', headers=self.headers_auth)
            print(f'# TESTE 7: {r.status_code}')
            self.registrar_resultado('Erro Semântico para ID Inexistente', 404, r.status_code)
            return True
        except Exception as e:
            print(f'Erro ao realizar Teste#7: {e}')
            return False

    def excecutar_todos_testes(self):
        try:
            
            #Teste 1
            self.health_check()
            #Teste 2
            self.invasao_SEM_API()
            # Teste 3
            self.invasao_COM_API_falsa()
            #Teste 4
            self.qa_fuzzing_quebrado()
            #Teste 5
            self.fluxo_autorizado_POST()
            # Teste 6
            self.fluxo_autorizado_GET()
            # Teste 7
            self.erro_semantico()

        except Exception as e:
            print(f'Erro API invalida ou desligada: {e}')
            return False

    def exportar_relatorio_json(self, caminho_arquivo):
        try:
            with open(caminho_arquivo, 'w', encoding='utf-8') as arquivo:
                lista = {'Total testes realizados': (self.passaram+self.falharam),
                         'Resultados': self.resultados,
                         'Passaram': self.passaram,
                         'Falharam': self.falharam}
                json.dump(lista, arquivo, ensure_ascii=False, indent=4)
                print(f'Relatório exportado com sucesso! : {caminho_arquivo}')
        except Exception as e:
            print(f'Erro ao exportar relatório: {e}')

app = SuiteTestesAppSec('http://127.0.0.1:8000', 'SOC-SUPER-KEY-2026')

app.excecutar_todos_testes()
app.exportar_relatorio_json('relatorio_qa_appsec.json')
