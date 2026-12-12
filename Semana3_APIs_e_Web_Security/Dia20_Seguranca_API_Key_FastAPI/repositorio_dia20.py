import sqlite3

class RepositorioAlertas:
    def __init__(self):
        self.conexao = sqlite3.connect('cofre_alertas_api.db', check_same_thread=False)
        self.cursor = self.conexao.cursor()
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS alertas(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_origem TEXT NOT NULL,
                descricao TEXT NOT NULL,
                status TEXT NOT NULL
            )
        ''')
        self.conexao.commit()

    def criar_alerta(self, ip_origem, descricao):
        try:
            self.cursor.execute('''
                INSERT INTO alertas(ip_origem, descricao, status) VALUES (?, ?, ?)
            ''', (ip_origem, descricao, 'ABERTO', ))
            self.conexao.commit()
            print(f'Alerta criado com sucesso!')
            return True
        except Exception as e:
            print(f'Erro ao criar alerta: {e}')
            return False

    def listar_alertas(self):
        self.cursor.execute('''
            SELECT * FROM alertas
        ''')
        alertas = self.cursor.fetchall()
        print(alertas)
        return alertas

    def fechar_alerta(self, id_alerta):
        try:
            self.cursor.execute('''
                UPDATE alertas SET status = 'RESOLVIDO' WHERE id = ? AND status = 'ABERTO'
            ''', (id_alerta, ))
            if self.cursor.rowcount == 0:
                print('Status erro id inválido ou não encontrado!')
                return False
            else:
                self.conexao.commit()
                print('Status atualizado com Sucesso!')
                return True
        except Exception as e:
            print(f'Erro ao atualizar alerta: {e}')
            return False

    def deletar_alerta(self, id_alerta):
        try:
            self.cursor.execute('''
                DELETE FROM alertas WHERE id = ?
            ''', (id_alerta, ))
            if self.cursor.rowcount == 0:
                print('Alerta erro id inválido ou não encontrado!')
                return False
            else:
                self.conexao.commit()
                print('Alerta deletado com sucesso!')
                return True
        except Exception as e:
            print(f'Erro ao deletar: {e}')
