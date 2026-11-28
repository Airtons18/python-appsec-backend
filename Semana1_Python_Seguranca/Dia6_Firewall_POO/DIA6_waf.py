import json

class FirewallWAF:
    def __init__(self, nome_servidor):
        self.nome_servidor = nome_servidor
        self.ips_banidos = []
        self.contagem_suspeitas = {}
        self.logs_eventos = []
        self.ips_confiaveis = ['192.168.0.1']
        self.assinaturas_ataque = ['/admin', '/.env', 'select', '../']

    def inspecionar_requisicao(self, ip, rota):
        if ip in self.ips_confiaveis:
            self.logs_eventos.append(f'Acesso {ip} VIP rota {rota}')
            print(f'Acesso Permitido! IP {ip} Confiável')

            return True
        elif ip in self.ips_banidos:
            self.logs_eventos.append(f'Impedido local {rota}')
            print(f'ACESSO NEGADO!')

            return False
        elif any(palavras in rota for palavras in self.assinaturas_ataque):
            if ip not in self.contagem_suspeitas:
                self.contagem_suspeitas[ip] = 1
            else:
                self.contagem_suspeitas[ip] += 1

            self.logs_eventos.append(f'Tentativa {self.contagem_suspeitas[ip]} local {rota}')
            if self.contagem_suspeitas[ip] >= 2:
                if ip not in self.ips_banidos:
                    self.ips_banidos.append(ip)
                    self.logs_eventos.append(f'IP foi banido permanentemente! rota {rota}')

            print(f'Tentativa.. {self.contagem_suspeitas[ip]} local {rota}')
            return False
        else:
            self.logs_eventos.append(f'Acesso permitido rota {rota}')
            print(f'Acesso Permitido! local {rota}')
            return True

    def relatorio_status(self):
        resultados = {
            'nome_servidor': self.nome_servidor,
            'ips_banidos': self.ips_banidos,
            'contagem_suspeitos': self.contagem_suspeitas,
            'logs_eventos': len(self.logs_eventos)
        }    
        return resultados

    def desbanir_ip(self, ip):
        if ip in self.ips_banidos:
            self.ips_banidos.remove(ip)
            self.contagem_suspeitas[ip] = 0
            print(f"IP {ip} foi Desbanido!")
            self.logs_eventos.append('IP foi Desbanido manualmente')

            return True
        else:
            print(f'IP {ip} não estava banido.')

            return False

    def adicionar_assinatura(self, novo_termo):
        if novo_termo not in self.assinaturas_ataque:
            print(f'Nova Assinatura adicionada {novo_termo}')
            self.logs_eventos.append(f'Nova Assinatura Adicionada {novo_termo}')
            self.assinaturas_ataque.append(novo_termo)

            return True
        else:
            print(f'Assinatua já existente!.')

            return False

    def processar_arquivo_log(self, caminho_arquivo):
        with open(caminho_arquivo, 'r', encoding='utf-8') as arquivo:
            for dados in arquivo:
                dados = dados.strip()
                info = dados.split(' | ')
                try:
                    if len(info) == 2:
                        self.inspecionar_requisicao(info[0], info[1])
                        self.logs_eventos.append(f'Processando arquivo {caminho_arquivo}')
                        print(f'Processando arquivo {caminho_arquivo}')
                        
                        
                    else:
                        print(f'Possivel linha corrompida.!')

                        
                except Exception:
                    print(Exception)
                

servidor = FirewallWAF("Servidor_Principal")

servidor.inspecionar_requisicao("10.0.0.1", "/home")
servidor.inspecionar_requisicao("10.0.0.1", "/produtos")
servidor.inspecionar_requisicao("10.0.0.1", "/.env")
servidor.inspecionar_requisicao("10.0.0.1", "/admin")
servidor.inspecionar_requisicao("10.0.0.1", "/home")
servidor.inspecionar_requisicao("192.168.0.1", "/admin")
servidor.inspecionar_requisicao("192.168.0.1", "/.env")
servidor.desbanir_ip("10.0.0.1")
servidor.inspecionar_requisicao("10.0.0.1", "/home")

servidor.adicionar_assinatura("<script>")
servidor.processar_arquivo_log('trafego_noite.log')
print(servidor.relatorio_status())
