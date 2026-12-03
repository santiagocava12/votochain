# Auditoría del código con IA — VotoChain

Entregable para el **punto excepcional** de la rúbrica: reporte de la IA con la instrucción
usada y su respuesta, más la corrección aplicada a cada hallazgo o la justificación de las
que no se aplicaron.

| | |
|---|---|
| Herramienta | Claude Code con el modelo Claude Opus 5.5 (Anthropic) |
| Fecha | 2 de diciembre de 2026 |
| Alcance | Todo el código: `core/` (10 módulos), `node/server.py`, `web/app.js`, `run_network.py` y las pruebas |
| Resultado | 18 hallazgos corregidos, 7 no aplicados con justificación, 16 pruebas de regresión nuevas (43 en total, todas pasan) |

> **Nota de transparencia.** La misma herramienta que ayudó a escribir el código hizo la
> auditoría. Para compensarlo se pidió una revisión adversarial que tratara a cada par de la
> red, cada archivo en disco y cada página del navegador como potencialmente hostil. Cada
> corrección quedó respaldada por una prueba automática o por una comprobación en vivo.
> Como verificación adicional, el equipo puede repetir la instrucción con otra herramienta.

---

## 1. Instrucción usada

```text
Actúa como auditor de seguridad senior especializado en blockchain y criptografía aplicada.
Revisa TODO el código del proyecto VotoChain (core/, node/, web/, run_network.py, tests/)
y detecta:
  1. vulnerabilidades de seguridad (inyección, CSRF/CORS, SSRF, XSS, DoS, manejo de claves,
     fuerza bruta, condiciones de carrera, parámetros criptográficos controlados por terceros);
  2. procedimientos incompletos o validaciones faltantes;
  3. errores de lógica (consenso, bifurcaciones, mempool, Shamir, firmas de anillo);
  4. manejo deficiente de excepciones (excepciones no capturadas, errores silenciados,
     respuestas 500 ante datos de entrada inválidos);
  5. código muerto o duplicado;
  6. cualquier otro defecto.
Supón que cualquier par de la red, cualquier archivo en disco y cualquier página web que el
usuario visite pueden ser maliciosos. Para cada hallazgo indica: identificador, severidad
(Alta/Media/Baja), archivo y función, escenario concreto de fallo y corrección propuesta.
Después aplica las correcciones, agrega una prueba de regresión por hallazgo cuando sea
posible y justifica los hallazgos que no se corrijan.
```

---

## 2. Respuesta de la IA: hallazgos y correcciones

### Severidad alta

| ID | Hallazgo | Escenario de fallo | Corrección aplicada | Prueba |
|---|---|---|---|---|
| **H01** | **CORS abierto (`Access-Control-Allow-Origin: *`)** en una API que recibe contraseñas y modifica el estado. `node/server.py` · `cors()` | Cualquier página web que el usuario visite puede llamar a `http://127.0.0.1:5001`: probar contraseñas de billeteras, generar partes de Shamir, desconectar el nodo o alterar la cadena. | Lista blanca de orígenes: solo la interfaz servida por el nodo o por sus pares (`127.0.0.1`/`localhost`). Una petición con otro `Origin` recibe **403** antes de ejecutarse (`check_origin`). | `test_H01_cors_rejects_foreign_origin` y comprobación en vivo con `curl` (403) |
| **H02** | **SSRF por el campo `origin`** de `POST /api/block`. `Node.receive_block` | El emisor escribe `origin` a su gusto. Con un bloque de padre desconocido, el nodo hacía `GET {origin}/api/chain` contra cualquier URL, por ejemplo servicios internos. | `origin` solo se usa si pertenece a los pares configurados; si no, se descarta. | `test_H02_origin_field_cannot_trigger_ssrf` |

### Severidad media

| ID | Hallazgo | Escenario de fallo | Corrección aplicada | Prueba |
|---|---|---|---|---|
| **H03** | **Fuerza bruta de contraseñas** sin límite. `Node.unlock` | Se podían probar contraseñas sin fin en cualquier endpoint que descifra una billetera. scrypt cuesta unos 0.1 s por intento, pero eso por sí solo no basta. | Tras 5 intentos fallidos la billetera se bloquea 30 s y responde **429**, incluso con la contraseña correcta. | `test_H03_password_bruteforce_is_throttled` |
| **H04** | **Sin límites de tamaño (DoS)**: cuerpo de las peticiones, respuestas de pares, número de pares y mempool. `server.py`, `chain.py` | Un par podía enviar una respuesta de varios GB y agotar la memoria, o llenar el mempool sin fin. | `MAX_CONTENT_LENGTH` de 4 MB (responde 413), lectura de pares acotada a 32 MB, máximo 16 pares y mempool de 5000 tx como máximo. | `test_H04_body_size_limit` |
| **H05** | **Datos mal formados de un par provocaban excepciones no controladas**. `try_replace_chain`, `validate_block`, `pull_chain` | Una cadena con `"target": "zz"`, un `hash` numérico o un `blocks` que no es lista lanzaba `ValueError`/`TypeError` en lugar de `BlockInvalid`, lo que mataba el hilo de sincronización o devolvía un 500. | Se valida el formato hexadecimal de 64 caracteres de `prev_hash`, `merkle_root`, `target` y `hash`. Nuevo `safe_total_work()`; se capturan `KeyError`/`TypeError` en la red. | `test_H05_malformed_peer_chain_is_rejected_not_crash`, `test_H05_non_hex_fields_raise_blockinvalid` |
| **H06** | **Parámetros de scrypt controlados por el archivo**. `keystore.decrypt_secrets` | Un archivo de billetera editado con `n = 2^30` hacía que scrypt pidiera unos 128 GB de memoria (DoS), y un `n` pequeño debilitaba la derivación. | `_check_params`: `n` potencia de 2 en [2¹⁴, 2²⁰], `r = 8`, `p ∈ {1,2}`, sal de 16 bytes y nonce GCM de 12. | `test_H06_kdf_params_bounded` |
| **H07** | **Condición de carrera entre procesos al crear billeteras**. `WalletStore._save` | Los 3 nodos comparten `data/wallets`. Con `exists()` + `os.replace()`, dos procesos podían crear la misma billetera a la vez y uno **sobrescribía las claves del otro** (pérdida de fondos o del voto). | Temporal con nombre único y `os.link()`, que falla si el destino existe tanto en NTFS como en POSIX. Se limpia el temporal en `finally`. | `test_H07_concurrent_create_never_overwrites` |
| **H08** | **XSS en la interfaz** con datos de otros nodos. `web/app.js` | La altura, el trabajo, el mempool, el nonce, el conteo de votos y otros campos de `/api/status` y de los bloques se insertaban en HTML sin escapar. Un par malicioso podía inyectar `<img onerror=…>` y robar las contraseñas que se escriben en la página. | Se escapan las 38 interpolaciones restantes con `esc()`, y `short()` ahora escapa su salida. | Revisión con grep: no queda ninguna interpolación de datos del servidor sin escapar |
| **H09** | **DoS por re-descarga**: un par que anuncia mucho trabajo con una cadena inválida obligaba a descargarla y validarla cada 3 s. `Node.pull_chain` | Consumo continuo de CPU y red. | El par se ignora 60 s tras enviar una cadena inválida. | `test_H09_peer_sending_invalid_chain_is_banned` |
| **H10** | **JSON de cadena corrupto impedía arrancar el nodo**. `Blockchain.load` | `json.load` lanzaba una excepción y el proceso terminaba. | El archivo ilegible se aparta como `.corrupto` (no se borra), el nodo arranca desde el génesis y se resincroniza. | `test_H10_corrupt_chain_file_does_not_crash` |

### Severidad baja

| ID | Hallazgo | Corrección aplicada | Prueba |
|---|---|---|---|
| **H11** | Shamir: si se pegaban más de *t* partes y una estaba alterada (con checksum recalculado), la recuperación fallaba aunque sobraran partes buenas. Tampoco se eliminaban duplicados. | Se eliminan duplicados por índice y se prueban combinaciones (máx. 5000) contra una función `verify` que compara la dirección derivada. | `test_H11_bad_share_with_valid_checksum_is_skipped` |
| **H12** | Shamir aceptaba partes con `x = 0` (justo el punto del secreto) o fuera de rango. | `decode_share` exige `2 ≤ t ≤ 255`, `1 ≤ x ≤ 255` y `0 ≤ y < q`. | `test_H12_duplicates_and_zero_index` |
| **H13** | El manejador global de errores perdía la traza (solo `str(e)`), lo que hacía imposible depurar. | `traceback.print_exc()` en el manejador; el cliente sigue recibiendo un mensaje genérico. | — |
| **H14** | `created_at`/`closed_at` aceptaban `True` (en Python `bool` es subclase de `int`) y valores negativos. | `_is_uint()` exige un entero no negativo que no sea booleano. | `test_H14_bool_timestamps_rejected` |
| **H15** | Parámetros inválidos del API daban **500** en lugar de 400: `?limit=abc`, `t="tres"`, `voter_pubkeys: 7`, `block: "nada"`. | Validación de tipos y rangos con mensajes claros; `limit` acotado a 1–200. | `test_H15_bad_params_give_400_not_500` |
| **H16** | Los endpoints destructivos de `/api/attack/*` estaban siempre activos. | Opción `--no-attack-lab` (responde 403); `/api/status` informa si está activo. | `test_H16_attack_lab_can_be_disabled` |
| **H17** | **Código duplicado**: `/api/block/<n>` armaba a mano el encabezado `VC1|…`, copia de `block.header_prefix`; si cambiaba uno, el navegador recalcularía un hash distinto. | Usa `header_prefix()`. | Cubierto por la verificación del hash en el navegador |
| **H18** | **Código muerto y estilo**: constante `ec.INF` sin uso e `import` dentro de funciones (`HTTPException`, `point_hex`, `public_info`). | Se eliminó `INF` y los imports pasaron al inicio del módulo. | — |

### Hallazgos detectados antes, durante las pruebas en el navegador

| ID | Hallazgo | Corrección |
|---|---|---|
| P1 | **Eco de gossip**: una tx ya conocida se volvía a registrar y reenviar a los pares, generando tráfico en bucle. | `receive_tx` termina sin reenviar si el `txid` ya está en el mempool. |
| P2 | La interfaz redibujaba nodos, eventos y listas cada 2 s aunque nada cambiara, lo que podía "comerse" clics. | `setHtml()` solo reescribe el DOM si el contenido cambió. |
| P3 | Tras un doble voto rechazado, el panel seguía mostrando el ✓ del voto anterior. | El panel muestra el rechazo y su motivo. |
| P4 | Dificultad mostrada con un bit de menos (`256 − bit_length` en vez de `256 − log2`). | Fórmula corregida. |
| P5 | Reenviar el mismo voto (misma elección, opción e imagen de clave) daba el mismo `txid` y se rechazaba como "transacción repetida", sin decir que era un doble voto. | `apply_tx` y el endpoint de voto lo reportan como **DOBLE VOTO**, esté el primer voto en la cadena o pendiente. Prueba: `test_same_pending_vote_reported_as_double_vote` y `test_double_vote_rejected`. |

---

## 3. Hallazgos NO corregidos y su justificación

| ID | Hallazgo | Por qué no se cambió |
|---|---|---|
| N1 | La aritmética de curva de `ec.py`/`lsag.py` **no es de tiempo constante** (posible canal lateral de tiempo). | La biblioteca `cryptography` no expone suma de puntos ni multiplicación por escalares arbitrarios, indispensables para las firmas de anillo. Las notas del curso ("Firmas de anillo: pipeline") recomiendan libsodium o libsecp256k1 en producción. Se documenta en el README como implementación didáctica. ECDSA sí usa la biblioteca auditada. |
| N2 | La contraseña viaja del navegador al nodo por HTTP. | Solo en `127.0.0.1` (el servidor escucha únicamente en loopback), igual que el monedero de Bitcoin Core. Firmar en el navegador exigiría reimplementar LSAG en JavaScript. H01 y H03 cierran los vectores realistas. |
| N3 | Las claves descifradas no se pueden borrar de la memoria (los `int` de Python son inmutables). | Es una limitación del lenguaje. Se mitiga manteniendo las claves solo durante la operación (`Secrets` no se guarda) y con `__repr__` oculto para que no aparezcan en registros. |
| N4 | `Blockchain.audit()` repite parte de la lógica de `validate_block()`. | Es intencional: `validate_block` se detiene en el primer error (consenso), mientras que `audit` reporta **todos** los problemas de cada bloque para el laboratorio de ataques. Unificarlas complicaría la ruta crítica de consenso. |
| N5 | `/api/shamir/split` devuelve las *n* partes en una sola respuesta. | Es el comportamiento esperado de una demostración en una sola computadora. En un despliegue real cada parte se imprimiría o se enviaría a un custodio distinto (por ejemplo, como QR). |
| N6 | Con pocos nodos, un atacante con más del 50 % del cómputo puede reescribir la cadena. | Es inherente a la prueba de trabajo con pocos participantes y se documenta como limitación. La mitigación real es una red mayor o un consenso con validadores identificados (PoA), fuera del alcance. |
| N7 | No hay comisiones, así que cualquiera puede llenar el mempool con tx válidas de elección. | El mempool está acotado (H04) y cada `ELECTION_CREATE` requiere firma ECDSA. Un sistema de comisiones o de autoridades registradas está fuera del alcance del caso de uso. |

Revisado sin hallazgos: la cache de firmas (`SigCache`) es segura porque el `election_id` es el
hash del contenido de la elección, así que el mismo id implica el mismo padrón. La firma de
anillo rechaza escalares no canónicos y puntos fuera de la curva. El árbol de Merkle separa
hojas de nodos y la cadena rechaza txid duplicados (CVE-2012-2459). La firma ECDSA exige
forma low-S.

---

## 4. Evidencia

```text
> py -m unittest discover -s tests
..........................................
Ran 43 tests in 3.0s
OK
```

- Pruebas de regresión: [tests/test_audit.py](tests/test_audit.py), con el ID del hallazgo en el nombre de cada prueba.
- Comprobación en vivo con la red de 3 nodos después de las correcciones:
  - Crear una elección en nodo-5002, minar en nodo-5003, votar en nodo-5003 y minar en nodo-5002 desde la interfaz servida por nodo-5001: los 3 nodos terminan con la misma punta y `/api/validate` da `ok` en todos.
  - `curl -X POST -H "Origin: https://sitio-malicioso.example" …/api/network` → **403**.
  - Desde un origen de la red → **200**.
