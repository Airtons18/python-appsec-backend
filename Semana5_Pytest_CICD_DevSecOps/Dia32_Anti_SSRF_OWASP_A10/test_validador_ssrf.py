import pytest
from validador_ssrf import validar_url_segura

#Este jeito seria eficaz se for testar varios com respostas diferentes.
#Exemplo se eu fosse testar o False e o True na mesma função.
@pytest.mark.parametrize('url, esperado', [
    ('file:///etc/passwd', False), 
    ('ftp://arquivos.com', False), 
    ('http://localhost:8000/admin', False), 
    ('http://servidor.local/api', False), 
    ('http://127.0.0.1/status', False), 
    ('http://192.168.0.10', False), 
    ('http://169.254.169.254/latest/meta-data/', False)
    ])
def test_urls_maliciosas(url, esperado):
    assert validar_url_segura(url) is esperado

@pytest.mark.parametrize('url', [
    'https://api.github.com/users', 
    'https://www.python.org', 
    'http://example.com/webhook'
    ])
def test_urls_publicas_validas(url):
    assert validar_url_segura(url) is True

