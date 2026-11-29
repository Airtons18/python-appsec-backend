import json

class IncidenteSeguranca:

    def __init__(self, data_hora, ip, rota, status_http):
        self.data_hora = data_hora
        self.ip = ip
        self.rota = rota
        self.status_http = int(status_http)
        self.nivel_severidade = 'BAIXO'

    def rota_e_http(self):
        black_words = ['admin', 'env', 'backup', 'sql']
        encontrou = False
        for palavras in black_words:
            if palavras in self.rota:
                encontrou = True

        if encontrou == True:
            return True

    def classificar_risco(self):
        if (self.rota_e_http() == True) or self.status_http == 403:
            self.nivel_severidade = 'CRITICO'

        elif self.status_http == 404:
            self.nivel_severidade = 'MEDIO'
        
        else:
            self.nivel_severidade = 'BAIXO'

        return self.nivel_severidade

    def para_dicionario(self):
        classificado = {
            'data_hora': self.data_hora,
            'ip': self.ip,
            'rota': self.rota,
            'status_http': self.status_http,
            'nivel_severidade': self.nivel_severidade
        }

        return classificado

class CentralSIEM:
    def __init__(self):
        self.total_linhas_validas = 0
        self.linhas_corrompidas = 0
        self.contagem_por_ip = {}
        self.incidentes_suspeitos = []

    def analisar_arquivo_log(self, caminho_arquivo):
        with open(caminho_arquivo, 'r', encoding='utf-8') as arquivo:
            for dados in arquivo:
                dados = dados.strip()
                info = dados.split(' | ')
                try:
                    if len(info) == 4 and info[3].isdigit() == True:
                        self.total_linhas_validas += 1
                        data_hora = info[0]
                        ip = info[1]
                        rota = info[2]
                        status_http = int(info[3])
                        iniciar = IncidenteSeguranca(data_hora ,ip, rota, status_http)
                        risco = iniciar.classificar_risco()
                        if (risco != 'BAIXO'):
                            self.incidentes_suspeitos.append(iniciar.para_dicionario())
                            if ip not in self.contagem_por_ip:
                                self.contagem_por_ip[ip] = 1
                            else:
                                self.contagem_por_ip[ip] += 1

                    else:
                        self.linhas_corrompidas += 1
                except Exception:
                    print(Exception)
                    self.linhas_corrompidas += 1

    def exportar_relatorio_json(self, nome_arquivo_saida):
        r_final = {
            'total_linhas_validas': self.total_linhas_validas,
            'linhas_corrompidas': self.linhas_corrompidas,
            'total_incidentes_suspeitos': len(self.incidentes_suspeitos),
            'contagem_por_ip': self.contagem_por_ip,
            'incidentes': self.incidentes_suspeitos
        }

        with open(nome_arquivo_saida, 'w', encoding='utf-8') as arquivo:
            json.dump(r_final, arquivo, indent=4, ensure_ascii=False)

        print(f'{nome_arquivo_saida} Relatório do SIEM foi gerado com sucesso!')

    def filtrar_alertas_criticos(self):
        apenas_criticos = []
        ips_para_bloqueio = []

        for dados in self.incidentes_suspeitos:
            ver = dados
            if ver['nivel_severidade'] == 'CRITICO':
                apenas_criticos.append(ver)

        for dados in self.contagem_por_ip:
            ver = dados
            if self.contagem_por_ip[dados] >= 2:
                ips_para_bloqueio.append(dados)

        print(f'Foram encontrados {len(apenas_criticos)} incidentes críticos! IPs para bloqueio: {ips_para_bloqueio}')
        lista_alertas = {
            'apenas_critico': apenas_criticos,
            'ips_para_bloqueio': ips_para_bloqueio
        }
        return lista_alertas

start = CentralSIEM()
start.analisar_arquivo_log('logs_dia7.log')
start.exportar_relatorio_json('relatorio_final_siem.json')
start.filtrar_alertas_criticos()
