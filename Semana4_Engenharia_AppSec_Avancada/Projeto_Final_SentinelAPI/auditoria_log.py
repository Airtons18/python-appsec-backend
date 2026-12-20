# CAPSTONE SENTINEL API — DIA 27 (Sprint 1: Módulo 1/2 — Auditoria & Security Logging OWASP A09)
# Escreva sua classe AuditoriaSOC 100% na mão abaixo:

import logging, re

class AuditoriaSOC:

    def __init__(self, caminho_log='sentinel_soc.log'):
        self.caminho_log = caminho_log
        logging.basicConfig(
            filename=self.caminho_log,
            level=logging.INFO,
            format='%(asctime)s | %(levelname)s | %(message)s',
            encoding='utf-8'
            )

    def sanitizar(self, texto):
        sanitizado = re.sub(r'\d{3}\.\d{3}\.\d{3}\-\d{2}', '***CPF-OCULTO***', texto)
        sanitizado = re.sub(r'Bearer\s+\S+', 'Bearer ***TOKEN-OCULTO***', sanitizado)
        return sanitizado

    def registrar(self, nivel, evento, detalhe):
        detalhe_limpo = self.sanitizar(detalhe)
        msg_struturada = f'{{evento={evento} | detalhe={detalhe_limpo}}}'
        if 'INFO' == nivel.upper():
            logging.info(msg_struturada)
        elif 'WARNING' == nivel.upper():
            logging.warning(msg_struturada)
        elif 'CRITICAL' == nivel.upper():
            logging.critical(msg_struturada)

        