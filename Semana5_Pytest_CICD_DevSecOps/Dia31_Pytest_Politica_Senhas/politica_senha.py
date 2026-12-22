import re

def validar_senha(senha):
    if len(senha) < 8:
        return False

    if re.search(r'\d', senha):
        if re.search(r'[a-z]', senha):
            if re.search(r'[A-Z]', senha):
                if re.search(r'[^a-aZ-Z0-9]', senha):
                    print('OK')
                    return True
    return False

