"""VotoChain: núcleo criptográfico y de cadena de bloques.

Módulos:
    hashing     -- SHA-256, doble SHA-256, codificación canónica
    ec          -- aritmética de la curva secp256k1 (puntos, hash a punto)
    lsag        -- firmas de anillo enlazables (LSAG) para votos anónimos
    signatures  -- ECDSA secp256k1 (biblioteca `cryptography`) para autoridades
    keystore    -- protección de claves privadas: scrypt + AES-256-GCM
    shamir      -- compartición de secretos de Shamir (t de n)
    merkle      -- árboles de Merkle y pruebas de inclusión
    transactions-- tipos de transacción y su verificación sin contexto
    block       -- estructura de bloque y prueba de trabajo
    chain       -- reglas de consenso, estado y resolución de bifurcaciones
"""
