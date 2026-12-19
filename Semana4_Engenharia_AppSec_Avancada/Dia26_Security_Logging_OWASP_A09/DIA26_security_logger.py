# DIA 26 (Semana 4 — Modo Hardcore) — Security Logging (OWASP A09) com `logging` + Sanitização LGPD/Token via Regex (`re.sub`)
# Docs oficiais logging: https://docs.python.org/3/library/logging.html
# Docs oficiais re (Regex): https://docs.python.org/3/library/re.html

import logging, re
'''
logging.basicConfig(
    filename='loja.log',
    level=logging.INFO,
    format='%(asctime)s | %(levelname)s | %(message)s',
    encoding='utf-8'
)
'''

class AuditorSegurancaLog:

    def __init__(self, caminho_log='auditoria_appsec.log'):
        self.caminho_log = caminho_log
        logging.basicConfig(
            filename=self.caminho_log,
            level=logging.INFO,
            format='%(asctime)s | %(levelname)s | %(message)s',
            encoding='utf-8'
        )
        self.contadores = {
            'INFO': 0,
            'WARNING': 0,
            'CRITICAL': 0
            }

    def sanitizar_mensagem(self, mensagem):
        sanitizar = mensagem
        sanitizar = re.sub(r'\d{3}\.\d{3}\.\d{3}\-\d{2}', '***CPF-OCULTO***', sanitizar)
        sanitizar = re.sub(r'Bearer\s+\S+', 'Bearer ***TOKEN-OCULTO***', sanitizar)
        sanitizado = sanitizar
        return sanitizado

    def registrar_evento(self, nivel, usuario, ip, detalhe):
        detalhe_limpo = self.sanitizar_mensagem(detalhe)
        msg_structure = f'{{user={usuario} | ip={ip} | msg={detalhe_limpo}}}'
        if 'INFO' == nivel.upper():
            self.contadores['INFO'] += 1
            logging.info(msg_structure)
        elif 'WARNING' == nivel.upper():
            self.contadores['WARNING'] += 1
            logging.warning(msg_structure)
        elif 'CRITICAL' == nivel.upper():
            self.contadores['CRITICAL'] += 1
            logging.critical(msg_structure)

    def resumo_auditoria_arquivo(self):
        try:
            with open(self.caminho_log, 'r', encoding='utf-8') as arquivo:
                contador = {
                    'INFO': 0,
                    'WARNING': 0,
                    'CRITICAL': 0
                }
                for dados in arquivo:
                    dados = dados.strip()
                    info = dados.split(' | ')
                    if 'INFO' in info:
                        contador['INFO'] += 1
                    elif 'WARNING' in info:
                        contador['WARNING'] += 1
                    else:
                        contador['CRITICAL'] += 1
                return contador
        except Exception as e:
            print(f'Erro ao ler o aquivo: {e}')

app = AuditorSegurancaLog()

app.registrar_evento('INFO', 'airton_admin', '192.168.1.10', 'Login realizado com sucesso')
app.registrar_evento('WARNING', 'airton_admin', '177.45.10.22', 'Falha de login cliente CPF 123.456.789-00')
app.registrar_evento('CRITICAL', 'airton_admin', '185.220.101.5', 'Tentativa de acesso admin com Bearer eyJhbGciOiJIUzI1NiJ9.SECRETO')
app.registrar_evento('CRITICAL', 'airton_admin', '185.220.101.5', 'SQL Injection detectado na rota /login')
print(app.resumo_auditoria_arquivo())
