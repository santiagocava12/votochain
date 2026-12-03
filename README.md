# VotoChain — voto electrónico anónimo y verificable sobre blockchain

Proyecto final de **Blockchain** (Facultad de Ingeniería, Universidad Anáhuac México).

## El problema

En una votación digital tradicional hay que confiar en el servidor que cuenta los votos:
puede alterar resultados, saber quién votó qué o dejar que alguien vote dos veces.
VotoChain resuelve tres requisitos que parecen contradictorios:

| Requisito | Cómo se cumple |
|---|---|
| Solo votan los del padrón | Cada voto lleva una **firma de anillo** sobre las claves del padrón: nadie de fuera puede producirla. |
| Nadie sabe quién votó qué | La firma de anillo prueba "lo firmó *alguno* del padrón" sin decir cuál (anonimato 1/n). |
| Nadie vota dos veces | La firma es **enlazable (LSAG)**: la *imagen de clave* es la misma si el mismo votante firma dos veces. |
| Nadie altera resultados | Los votos quedan en una cadena de bloques con **PoW**, replicada en varios nodos que la validan completa. |
| Cada votante comprueba que su voto se contó | **Recibo**: prueba de inclusión de Merkle verificada en el navegador del votante. |

## Cómo cubre la rúbrica

| Criterio | Implementación | Dónde |
|---|---|---|
| **Técnica adicional** | **(c) Firma de anillo (2 pts)**: LSAG sobre secp256k1, con separación de dominio, anillo canónico y escalares canónicos. Además **(b) Shamir** t-de-n para respaldar la billetera de la autoridad. | [core/lsag.py](core/lsag.py), [core/shamir.py](core/shamir.py) |
| **Métodos de verificación** | Se verifican hash recalculado (doble SHA-256), PoW, enlace `prev_hash`, ajuste de dificultad, timestamps, raíz de Merkle, firmas ECDSA de la autoridad, firmas de anillo de cada voto, doble voto, padrón y cierre. Rechaza datos alterados (pestaña *Laboratorio de ataques*). | [core/chain.py](core/chain.py) `validate_block`, `audit` |
| **Salvaguarda de la clave privada** | Archivo de billetera cifrado con **AES-256-GCM**; clave derivada de la contraseña con **scrypt** (N=2¹⁵). Los datos públicos van como AAD (detecta manipulación). Nunca en texto plano ni en el código. | [core/keystore.py](core/keystore.py) |
| **Consenso funcional** | **Prueba de trabajo** estilo Bitcoin: `SHA256(SHA256(encabezado)) < target`, reajuste de dificultad cada 5 bloques (acotado ×4), **regla de mayor trabajo acumulado** Σ 2²⁵⁶/(T+1) para resolver bifurcaciones. | [core/block.py](core/block.py), [core/chain.py](core/chain.py) |
| **Distribución de la cadena** | 3+ nodos independientes (procesos y archivos distintos) con difusión (gossip) de transacciones y bloques, y sincronización periódica que descarga, **valida completa** y adopta la cadena más pesada. Simulación de partición de red. | [node/server.py](node/server.py) |
| **Agregado particular** | (1) **Recibo de voto verificable** con prueba de Merkle comprobada en el navegador (`crypto.subtle`). (2) **Laboratorio de ataques** interactivo. (3) Imagen de clave **por elección**: los votos de una persona no se pueden enlazar entre elecciones distintas. (4) **Autorreparación** de un nodo con datos corruptos. | [web/app.js](web/app.js) |
| **Solución del problema** | Flujo completo: crear billeteras → crear elección con padrón → votar anónimamente → minar → cerrar → resultados idénticos en todos los nodos → verificar recibo. | interfaz web |
| **Entrega** | Este README (instalación/ejecución) + 43 pruebas automáticas. | [tests/](tests/) |
| **Punto excepcional** | Auditoría del código con IA: instrucción, 18 hallazgos corregidos con prueba de regresión y 7 justificados. | [AUDITORIA_IA.md](AUDITORIA_IA.md) |

## Arquitectura

```
votochain/
├── core/                  lógica (sin red, probada con unittest)
│   ├── hashing.py         SHA-256, doble SHA-256, JSON canónico, hash con dominio
│   ├── ec.py              aritmética de secp256k1, hash-a-punto
│   ├── lsag.py            firmas de anillo enlazables
│   ├── signatures.py      ECDSA (biblioteca cryptography), forma low-S
│   ├── keystore.py        billeteras cifradas (scrypt + AES-GCM)
│   ├── shamir.py          compartición de secretos sobre F_(2^521−1)
│   ├── merkle.py          árbol de Merkle con separación hoja/nodo y pruebas
│   ├── transactions.py    ELECTION_CREATE, VOTE, ELECTION_CLOSE
│   ├── block.py           encabezado, PoW, trabajo
│   └── chain.py           consenso, estado, mempool, bifurcaciones, auditoría
├── node/server.py         nodo: API REST + P2P + minero + billetera
├── web/                   interfaz de pruebas (HTML/CSS/JS sin dependencias)
├── tests/                pruebas unitarias (test_core) y de regresión de la auditoría (test_audit)
├── AUDITORIA_IA.md        reporte de la auditoría con IA
└── run_network.py         levanta N nodos interconectados
```

### Transacciones
- **ELECTION_CREATE** — firmada con ECDSA por la autoridad (identidad pública, no repudio). Incluye título, opciones y el **padrón** (claves públicas de voto, en orden canónico). Su `txid` es el id de la elección, por lo que el padrón queda fijado por contenido.
- **VOTE** — `{election_id, choice, key_image}` + firma LSAG `(c0; s0..sn-1)` sobre el padrón. Contexto de la firma = `election_id`.
- **ELECTION_CLOSE** — firmada por la misma autoridad. Después no se aceptan votos y los nodos publican el conteo.

El `txid` es `SHA256(type ‖ body)`: la firma queda fuera para que recodificarla no cambie la identidad (anti-maleabilidad).

### Bloque
`VC1|índice|timestamp|hash_anterior|raíz_merkle|target|minero|nonce` → `hash = SHA256(SHA256(·))`, válido si `hash < target`.

## Instalación

Requiere **Python 3.10+**.

```powershell
cd votochain
py -m pip install -r requirements.txt
```

## Ejecución

```powershell
py run_network.py
```

Abre **http://127.0.0.1:5001**. Opciones: `--nodes 4`, `--difficulty-bits 18`, `--block-time 6`, `--reset` (borra las cadenas, conserva billeteras).
Un nodo suelto acepta además `--no-attack-lab` para desactivar los endpoints del laboratorio de ataques.

Un nodo suelto: `py -m node.server --port 5001 --peers http://127.0.0.1:5002`

Pruebas:

```powershell
py -m unittest discover -s tests -v
```

## Guion de demostración (≈5 min)

Recorrido detallado para la presentación, con el criterio de la rúbrica de cada paso: [GUIA_DEMO.md](GUIA_DEMO.md).

Atajos de la interfaz: **Ctrl K** (o `/`) abre la paleta de acciones para minar, verificar o cambiar de sección sin buscar botones; las teclas **1–6** cambian de sección. El panel *Recorrido de la demo* marca cada paso conforme se cumple.

1. **Billeteras** → *Crear 6 billeteras de ejemplo* (contraseña `demo-1234`). *Ver archivo en disco* muestra que las claves van cifradas.
2. **Elecciones** → título, opciones, marca ana/beto/carla/dani/eva como padrón, autoridad = `autoridad`, firmar. En la barra lateral pulsa **Minar** en cualquier nodo: los tres nodos muestran la misma punta (mismo color).
3. Abre la elección y vota con varias billeteras. Intenta votar **dos veces** con la misma: *DOBLE VOTO*. Intenta votar con `autoridad` (no está en el padrón): rechazado.
4. Mina, cierra la elección con la autoridad y vuelve a minar: aparecen los resultados.
5. **Cadena** → clic en un bloque: el navegador recalcula el doble SHA-256 del encabezado. *Verificar cadena completa*.
6. **Recibo de voto** → pega el txid de tu voto: la prueba de Merkle se recalcula en tu navegador.
7. **Respaldo Shamir** → reparte la billetera `autoridad` 3-de-5, recupera con 3 partes (con 2 falla).
8. **Laboratorio de ataques** → alterar un bloque, voto de intruso, bloque sin PoW, partición de red.

## Notas de seguridad y limitaciones (honestas)
- La aritmética de curva de `ec.py`/`lsag.py` es Python puro, **no de tiempo constante**: adecuada para fines didácticos, no para producción (allí se usaría libsodium/libsecp256k1). ECDSA sí usa la biblioteca auditada `cryptography`.
- La billetera vive en el nodo local (como el monedero de Bitcoin Core): la contraseña viaja del navegador al nodo en `127.0.0.1`. En producción se firmaría en el cliente o en un dispositivo de hardware.
- La red es local y los pares se configuran a mano; no hay descubrimiento (Kademlia) ni cifrado de transporte.
- La elección es de **voto público y votante anónimo**: el sentido de cada voto es visible en la cadena, pero no quién lo emitió. El conteo solo se muestra en la interfaz tras el cierre.
- PoW con dificultad baja para que la demo sea ágil; con pocos nodos, un atacante con mayoría de cómputo podría reescribir la cadena (ataque del 51 %).
