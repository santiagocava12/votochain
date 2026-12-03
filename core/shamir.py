"""Compartición de secretos de Shamir (t de n) sobre el campo primo F_q,
q = 2^521 - 1 (primo de Mersenne, mayor que los 512 bits del secreto).

Uso en VotoChain: respaldo de la billetera de una autoridad electoral. Las
dos claves secretas (64 bytes) se reparten entre n custodios; cualesquiera t
pueden reconstruirlas, con t-1 no se obtiene ninguna información.

Formato de cada parte (texto, se puede imprimir o convertir a QR):
    vcshare1:<dirección>:<t>:<x>:<y hex>:<checksum>
El checksum (SHA-256 truncado) detecta errores de transcripción en una parte,
y la dirección permite comprobar que el secreto reconstruido es el correcto.
"""
import itertools
import secrets

from .hashing import sha256_hex

Q = 2 ** 521 - 1
PREFIX = "vcshare1"


class ShamirError(ValueError):
    pass


def _eval_poly(coeffs, x):
    acc = 0
    for c in reversed(coeffs):            # Horner
        acc = (acc * x + c) % Q
    return acc


def split_int(secret: int, t: int, n: int):
    if not (0 <= secret < Q):
        raise ShamirError("secreto fuera del campo")
    if not (2 <= t <= n <= 255):
        raise ShamirError("se requiere 2 <= t <= n <= 255")
    coeffs = [secret] + [secrets.randbelow(Q) for _ in range(t - 1)]
    return [(x, _eval_poly(coeffs, x)) for x in range(1, n + 1)]


def recover_int(points) -> int:
    """Interpolación de Lagrange evaluada en x = 0."""
    xs = [x for x, _ in points]
    if len(set(xs)) != len(xs):
        raise ShamirError("partes repetidas")
    total = 0
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                num = num * (-xj) % Q
                den = den * (xi - xj) % Q
        total = (total + yi * num * pow(den, -1, Q)) % Q
    return total


def _checksum(body: str) -> str:
    return sha256_hex(body.encode())[:8]


def encode_share(address: str, t: int, x: int, y: int) -> str:
    body = f"{PREFIX}:{address}:{t}:{x}:{format(y, 'x')}"
    return f"{body}:{_checksum(body)}"


def decode_share(text: str):
    text = text.strip()
    parts = text.split(":")
    if len(parts) != 6 or parts[0] != PREFIX:
        raise ShamirError("formato de parte inválido")
    body, chk = ":".join(parts[:5]), parts[5]
    if _checksum(body) != chk:
        raise ShamirError(f"checksum incorrecto en la parte {parts[3]}: ¿error al copiarla?")
    try:
        addr, t, x, y = parts[1], int(parts[2]), int(parts[3]), int(parts[4], 16)
    except ValueError:
        raise ShamirError("valores numéricos inválidos en la parte") from None
    # x = 0 es justo donde vive el secreto: una "parte" con x = 0 no es válida
    if not (2 <= t <= 255 and 1 <= x <= 255 and 0 <= y < Q):
        raise ShamirError("parte fuera de rango (t, x o y)")
    return addr, t, x, y


def split_secret_bytes(secret: bytes, address: str, t: int, n: int):
    return [encode_share(address, t, x, y)
            for x, y in split_int(int.from_bytes(secret, "big"), t, n)]


MAX_COMBINATIONS = 5000


def recover_secret_bytes(shares, length: int, verify=None):
    """Reconstruye el secreto. Si se dan más de t partes y `verify(addr, bytes)`
    está disponible, prueba combinaciones de t partes hasta encontrar una que
    verifique: así una parte alterada (con checksum recalculado) no impide la
    recuperación si sobran partes buenas."""
    decoded = [decode_share(s) for s in shares if s.strip()]
    if not decoded:
        raise ShamirError("no se proporcionaron partes")
    addrs = {d[0] for d in decoded}
    ts = {d[1] for d in decoded}
    if len(addrs) != 1 or len(ts) != 1:
        raise ShamirError("las partes pertenecen a respaldos distintos")
    address, t = addrs.pop(), ts.pop()
    by_x = {}
    for d in decoded:                       # la misma parte pegada dos veces cuenta una vez
        if d[2] in by_x and by_x[d[2]] != d[3]:
            raise ShamirError(f"dos partes distintas con el mismo índice {d[2]}")
        by_x[d[2]] = d[3]
    points = sorted(by_x.items())
    if len(points) < t:
        raise ShamirError(f"se necesitan al menos {t} partes distintas; se dieron {len(points)}")
    for n_try, combo in enumerate(itertools.combinations(points, t)):
        if n_try >= MAX_COMBINATIONS:
            break
        secret = recover_int(list(combo))
        if secret >= 2 ** (8 * length):
            continue
        raw = secret.to_bytes(length, "big")
        if verify is None or verify(address, raw):
            return address, raw
    raise ShamirError("ninguna combinación de partes reconstruye la billetera (¿partes alteradas?)")
