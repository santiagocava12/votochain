"""Aritmética de la curva elíptica secp256k1 (y^2 = x^3 + 7 sobre F_p).

Se implementa en Python puro porque las firmas de anillo necesitan sumar
puntos y multiplicar por escalares arbitrarios, operaciones que la biblioteca
`cryptography` no expone. Se usan coordenadas jacobianas para evitar una
inversión modular por cada suma.

AVISO: implementación didáctica, no es de tiempo constante.
"""
import secrets

from .hashing import tagged_hash

# Parámetros de secp256k1 (SEC 2)
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)          # el punto al infinito (neutro) se representa con None


class InvalidPoint(ValueError):
    pass


def is_on_curve(pt) -> bool:
    if pt is None:
        return False
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - x * x * x - 7) % P == 0


# ---------------------------------------------------------------- jacobianas
def _to_jac(pt):
    return (pt[0], pt[1], 1) if pt is not None else (0, 1, 0)


def _from_jac(j):
    x, y, z = j
    if z == 0:
        return None
    zi = pow(z, -1, P)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 * zi % P)


def _jac_double(j):
    x, y, z = j
    if z == 0 or y == 0:
        return (0, 1, 0)
    ysq = y * y % P
    s = 4 * x * ysq % P
    m = 3 * x * x % P  # a = 0
    nx = (m * m - 2 * s) % P
    ny = (m * (s - nx) - 8 * ysq * ysq) % P
    nz = 2 * y * z % P
    return (nx, ny, nz)


def _jac_add(j1, j2):
    x1, y1, z1 = j1
    x2, y2, z2 = j2
    if z1 == 0:
        return j2
    if z2 == 0:
        return j1
    z1s, z2s = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2s % P, x2 * z1s % P
    s1, s2 = y1 * z2s * z2 % P, y2 * z1s * z1 % P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(j1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h2 = h * h % P
    h3 = h * h2 % P
    u1h2 = u1 * h2 % P
    nx = (r * r - h3 - 2 * u1h2) % P
    ny = (r * (u1h2 - nx) - s1 * h3) % P
    nz = h * z1 * z2 % P
    return (nx, ny, nz)


def _jac_mul(j, k):
    result = (0, 1, 0)
    addend = j
    while k:
        if k & 1:
            result = _jac_add(result, addend)
        addend = _jac_double(addend)
        k >>= 1
    return result


# ---------------------------------------------------------------- API pública
def point_add(a, b):
    return _from_jac(_jac_add(_to_jac(a), _to_jac(b)))


def scalar_mult(k: int, pt=G):
    k %= N
    if k == 0 or pt is None:
        return None
    return _from_jac(_jac_mul(_to_jac(pt), k))


def double_mult(a: int, pa, b: int, pb):
    """a*PA + b*PB (usado en cada eslabón del anillo)."""
    ja = _jac_mul(_to_jac(pa), a % N)
    jb = _jac_mul(_to_jac(pb), b % N)
    return _from_jac(_jac_add(ja, jb))


def random_scalar() -> int:
    """Escalar uniforme en [1, N-1] con un generador criptográfico."""
    while True:
        k = secrets.randbelow(N)
        if k != 0:
            return k


def encode_point(pt) -> bytes:
    """Codificación comprimida SEC1 (33 bytes)."""
    if pt is None:
        raise InvalidPoint("no se puede codificar el punto al infinito")
    x, y = pt
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def decode_point(data: bytes):
    """Decodifica y VALIDA un punto: debe estar en la curva y no ser el neutro.

    secp256k1 tiene cofactor 1, así que todo punto de la curva distinto del
    neutro pertenece al subgrupo de orden primo N.
    """
    if len(data) != 33 or data[0] not in (2, 3):
        raise InvalidPoint("codificación de punto inválida")
    x = int.from_bytes(data[1:], "big")
    if x >= P:
        raise InvalidPoint("coordenada fuera del campo")
    alpha = (pow(x, 3, P) + 7) % P
    y = pow(alpha, (P + 1) // 4, P)  # P ≡ 3 (mod 4)
    if y * y % P != alpha:
        raise InvalidPoint("el punto no está en la curva")
    if (y & 1) != (data[0] & 1):
        y = P - y
    pt = (x, y)
    if not is_on_curve(pt):
        raise InvalidPoint("el punto no está en la curva")
    return pt


def point_hex(pt) -> str:
    return encode_point(pt).hex()


def point_from_hex(h: str):
    try:
        return decode_point(bytes.fromhex(h))
    except ValueError as e:
        raise InvalidPoint(str(e)) from e


def hash_to_scalar(tag: str, *parts: bytes) -> int:
    """H_s: SHA-512 (64 bytes) reducido módulo N -> distribución casi uniforme."""
    return int.from_bytes(tagged_hash(tag, *parts), "big") % N


def hash_to_point(tag: str, *parts: bytes):
    """H_p: hash a punto por "probar e incrementar".

    Nadie conoce el logaritmo discreto del punto resultante respecto de G,
    requisito para que la imagen de clave de LSAG no revele al firmante.
    """
    ctr = 0
    while True:
        h = tagged_hash(tag, ctr.to_bytes(4, "big"), *parts)
        x = int.from_bytes(h[:32], "big") % P
        alpha = (pow(x, 3, P) + 7) % P
        y = pow(alpha, (P + 1) // 4, P)
        if y * y % P == alpha:
            if y & 1:
                y = P - y
            return (x, y)
        ctr += 1
