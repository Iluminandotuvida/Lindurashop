"""Utilidades de seguridad: contraseñas (bcrypt) y validación de CLABE."""

import secrets
import string

import bcrypt

# bcrypt solo considera los primeros 72 bytes de la contraseña.
_BCRYPT_MAX_BYTES = 72
_BCRYPT_ROUNDS = 12
_CARACTERES_PASSWORD = string.ascii_letters + string.digits + "!@#$%^&*"


def generar_password_segura(longitud: int = 16) -> str:
    """Genera una contraseña criptográficamente segura."""
    if longitud < 8:
        raise ValueError("La longitud mínima de la contraseña es de 8 caracteres.")
    return "".join(secrets.choice(_CARACTERES_PASSWORD) for _ in range(longitud))


def _password_a_bytes(password: str) -> bytes:
    """Codifica la contraseña y la limita al máximo de bcrypt."""
    return password.encode("utf-8")[:_BCRYPT_MAX_BYTES]


def hashear_password(password: str) -> str:
    """Convierte una contraseña en texto plano a un hash seguro con bcrypt."""
    salt = bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)
    return bcrypt.hashpw(_password_a_bytes(password), salt).decode("utf-8")


def verificar_password(hash_guardado: str, password_ingresada: str) -> bool:
    """Verifica si la contraseña coincide con el hash almacenado."""
    try:
        return bcrypt.checkpw(
            _password_a_bytes(password_ingresada), hash_guardado.encode("utf-8")
        )
    except ValueError:
        return False


def validar_clabe(clabe: str) -> dict:
    """Valida la estructura y el dígito verificador de una CLABE de 18 dígitos."""
    if len(clabe) != 18 or not clabe.isdigit():
        return {
            "valida": False,
            "error": "La CLABE debe tener exactamente 18 dígitos numéricos.",
        }

    pesos = (3, 7, 1)
    suma_ponderada = sum(
        int(digito) * pesos[i % 3] for i, digito in enumerate(clabe[:17])
    )
    dv_calculado = (10 - (suma_ponderada % 10)) % 10
    dv_real = int(clabe[17])

    return {
        "valida": dv_calculado == dv_real,
        "banco": clabe[0:3],
        "plaza": clabe[3:6],
        "cuenta": clabe[6:17],
        "dv_real": dv_real,
        "dv_calculado": dv_calculado,
    }


if __name__ == "__main__":
    # 1. Flujo de contraseña con bcrypt
    nueva_pass = generar_password_segura()
    hash_pass = hashear_password(nueva_pass)
    es_correcta = verificar_password(hash_pass, nueva_pass)

    print(f"Contraseña generada : {nueva_pass}")
    print(f"Hash (para guardar) : {hash_pass}")
    print(f"Verificación        : {es_correcta}\n")

    # 2. Flujo de CLABE
    resultado_clabe = validar_clabe("012180000118234511")
    print("Resultado CLABE     :", resultado_clabe)
