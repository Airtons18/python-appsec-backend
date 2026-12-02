import sqlite3

class BancoSOC:
    def __init__(self):
        self.conexao = sqlite3.connect('soc_relacional.db')
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS servidores(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome_servidor TEXT NOT NULL,
                ip_local TEXT NOT NULL)
        ''')
        self.conexao.commit()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS alertas(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                id_servidor INTEGER NOT NULL,
                ip_atacante TEXT NOT NULL,
                tipo_ataque TEXT NOT NULL
            )
        ''')
        self.conexao.commit()

    def cadastrar_servidor(self, nome_servidor, ip_local):
        self.cursor.execute('''
            INSERT INTO servidores(nome_servidor, ip_local) VALUES (?, ?)
        ''', (nome_servidor, ip_local,))
        self.conexao.commit()

    def registrar_alerta(self, id_servidor, ip_atacante, tipo_ataque):
        self.cursor.execute('''
            INSERT INTO alertas(id_servidor, ip_atacante, tipo_ataque)
            VALUES (?,?,?)
        ''', (id_servidor, ip_atacante, tipo_ataque))
        self.conexao.commit()

    def relatorio_ataques_com_servidor(self):
        self.cursor.execute('''
            SELECT alertas.ip_atacante, alertas.tipo_ataque,
            servidores.nome_servidor, servidores.ip_local
            FROM servidores
            INNER JOIN alertas ON alertas.id_servidor = servidores.id
        ''')
        r_a_s = self.cursor.fetchall()
        print(r_a_s)
        return r_a_s

    def buscar_ataques_por_nome_servidor(self, nome_servidor):
        self.cursor.execute('''
            SELECT alertas.ip_atacante, alertas.tipo_ataque,
                servidores.nome_servidor, servidores.ip_local
                FROM servidores
                INNER JOIN alertas ON alertas.id_servidor = servidores.id
                WHERE servidores.nome_servidor = ?
        ''', (nome_servidor,))
        bus_ata_por_ser = self.cursor.fetchall()
        print(bus_ata_por_ser)
        return bus_ata_por_ser

    def contagem_ataques_por_servidor(self):
        self.cursor.execute('''
            SELECT servidores.nome_servidor, COUNT(*) as total FROM
            servidores INNER JOIN alertas ON alertas.id_servidor = servidores.id
            GROUP BY servidores.nome_servidor
        ''')
        con_ata_por_ser = self.cursor.fetchall()
        print(con_ata_por_ser)
        return con_ata_por_ser
    
run = BancoSOC()
# Cadastrar 2 Servidores
run.cadastrar_servidor('Servidor_Pagamentos_Pix', '10.0.0.10')
run.cadastrar_servidor('Servidor_Portal_Web', '10.0.0.20')

# Cadastrar 3 alertas de ataque
run.registrar_alerta(1, '45.33.32.156', 'SQL Injection')
run.registrar_alerta(1, '185.220.101.5', 'Brute Force')
run.registrar_alerta(2, '99.88.77.66', 'XSS')

run.relatorio_ataques_com_servidor()
run.buscar_ataques_por_nome_servidor('Servidor_Pagamentos_Pix')
run.contagem_ataques_por_servidor()