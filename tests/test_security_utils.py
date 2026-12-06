import re

import pytest

from security_utils import (
    generar_password_segura,
    hashear_password,
    validar_clabe,
    verificar_password,
)


def test_password_longitud_y_caracteres():
    password = generar_password_segura(20)
    assert len(password) == 20
    assert re.fullmatch(r"[A-Za-z0-9!@#$%^&*]{20}", password)


def test_password_longitud_minima():
    with pytest.raises(ValueError):
        generar_password_segura(4)


def test_hash_y_verificacion_correcta():
    password = generar_password_segura()
    hash_guardado = hashear_password(password)
    assert hash_guardado.startswith("$2b$12$")
    assert verificar_password(hash_guardado, password) is True


def test_verificacion_password_incorrecta():
    hash_guardado = hashear_password("Correcta#123")
    assert verificar_password(hash_guardado, "Incorrecta#123") is False


def test_verificacion_hash_invalido_no_lanza_excepcion():
    assert verificar_password("no-es-un-hash", "cualquiera") is False


def test_clabe_valida():
    resultado = validar_clabe("012180000118234511")
    assert resultado["valida"] is True
    assert resultado["banco"] == "012"
    assert resultado["plaza"] == "180"
    assert resultado["cuenta"] == "00011823451"
    assert resultado["dv_real"] == resultado["dv_calculado"] == 1


def test_clabe_digito_verificador_incorrecto():
    resultado = validar_clabe("012180000118234512")
    assert resultado["valida"] is False
    assert resultado["dv_real"] == 2
    assert resultado["dv_calculado"] == 1


@pytest.mark.parametrize("clabe", ["01218000011823451", "0121800001182345111", "01218000011823451a"])
def test_clabe_estructura_invalida(clabe):
    resultado = validar_clabe(clabe)
    assert resultado["valida"] is False
    assert "error" in resultado
