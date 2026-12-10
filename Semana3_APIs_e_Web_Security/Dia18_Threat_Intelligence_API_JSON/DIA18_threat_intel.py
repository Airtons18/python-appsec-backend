import sqlite3
import requests

class ThreatIntelligenceIP:
    def __init__(self):
        self.conexao = sqlite3.connect('threat_intel.db')
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS ips_analisados(
                id INTEGER PRIMARY KEY NOT NULL,
                ip TEXT NOT NULL UNIQUE,
                pais TEXT NOT NULL,
                cidade TEXT NOT NULL,
                provedor_isp TEXT NOT NULL,
                alerta_geoblocking TEXT NOT NULL
            )
        ''')
        self.conexao.commit()

    def enriquecer_ip(self, ip):
        resposta = requests.get(f'http://ip-api.com/json/{ip}', timeout=5)
        headers = resposta.json() #Tranforma a resposta em json

        if headers['status'].lower() == 'success':
            if headers['country'].lower() == 'brazil':
                alerta_geoblocking = 'PERMITIDO'
            else:
                alerta_geoblocking = 'BLOQUEAR_EXTERIOR'
            self.cursor.execute('''
                INSERT INTO ips_analisados(ip, pais, cidade, provedor_isp, alerta_geoblocking)
                    VALUES (?, ?, ?, ?, ?)
            ''', (ip, headers['country'], headers['city'], headers['isp'], alerta_geoblocking, ))
            self.conexao.commit()
            print(f'IP: {ip}, WHOIS: {headers['country']}, {headers['city']}, {alerta_geoblocking}')
            return True
        else:
            print(f'IP privado ou inválido')
            return False
        
    def processar_arquivo_ips(self, caminho_aquivo):
        try:
            with open(caminho_aquivo, 'r', encoding='utf-8') as arquivo:
                for dados in arquivo:
                    dados = dados.strip()
                    self.enriquecer_ip(dados)
            return True
        except Exception as e:
            print(f'Erro ao processar arquivo: {e}')
            return False

    def listar_ips_estrangeiros(self):
        self.cursor.execute('''
            SELECT * FROM ips_analisados WHERE alerta_geoblocking = 'BLOQUEAR_EXTERIOR'
        ''')
        ips_estrangeiros = self.cursor.fetchall()
        if not ips_estrangeiros:
            return False
        else:
            print(ips_estrangeiros)
            return ips_estrangeiros

app = ThreatIntelligenceIP()

app.processar_arquivo_ips('ips_suspeitos.txt')
app.listar_ips_estrangeiros()