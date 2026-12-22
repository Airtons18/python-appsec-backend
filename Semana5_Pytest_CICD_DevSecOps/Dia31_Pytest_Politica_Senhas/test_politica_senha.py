import pytest
from politica_senha import validar_senha

@pytest.mark.parametrize('senha', ['acbDCB**', 'acbdcb78', 'acbDCB&*', 'ABCDCB7*'])
def test_senhas_fracas(senha):
    assert validar_senha(senha) is False

@pytest.mark.parametrize('senha', ['Senha@2026', 'PyTest#99', 'Abcdef1!'])
def test_senhas_fortes(senha):
    assert validar_senha(senha) is True

