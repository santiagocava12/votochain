# Guía de demostración — VotoChain

Recorrido paso a paso para la presentación (unos 12 minutos). Cada paso dice qué criterio de la rúbrica demuestra.
Contraseña de todas las billeteras de ejemplo: `demo-1234`.

## 0. Antes de empezar (5 minutos antes)

1. Abre PowerShell y entra a la carpeta:
   ```powershell
   cd "C:\anahuac\Blockchain\Proyecto final\votochain"
   ```
2. Levanta la red con la cadena vacía (las billeteras se conservan):
   ```powershell
   py run_network.py --reset
   ```
   Deja esa ventana abierta. Para apagar al final: **Ctrl + C**.
3. Abre **http://127.0.0.1:5001** en Chrome o Edge, a pantalla completa.
4. Si la presentación es en otra computadora, instala antes, una sola vez: `py -m pip install -r requirements.txt` (Python 3.10 o más nuevo).

Atajos útiles: **Ctrl + K** abre el buscador de acciones; las teclas **1 a 6** cambian de sección.

## 1. La red (Distribución de la cadena · Consenso)

- En el panel derecho están los 3 nodos (5001, 5002, 5003) con altura, punta y dificultad.
- Qué decir: "Cada nodo guarda su propia copia; si el color de la punta es igual, tienen la misma cadena".

## 2. Billeteras (Salvaguarda de la clave privada)

1. Pestaña **Billeteras** → **Crear 6 billeteras de ejemplo** (si ya existen, el aviso lo dice; no pasa nada).
2. En **autoridad**, pulsa **Ver archivo cifrado**.
3. Qué señalar: la clave privada solo existe dentro de `cipher.ct` (AES-256-GCM); la llave sale de la contraseña con scrypt (`kdf`); los datos públicos van como AAD. Nunca hay claves en texto plano ni en el código.
4. Opcional: cinco contraseñas equivocadas bloquean la billetera 30 segundos.

## 3. Crear la elección (Técnica adicional · Consenso)

1. Pestaña **Elecciones**. Título: `Presidencia de la sociedad de alumnos`. Opciones (una por línea): `Planilla Azul` y `Planilla Verde`.
2. En el padrón marca **ana, beto, carla, dani, eva** (forman el anillo).
3. Autoridad: **autoridad**, contraseña `demo-1234` → **Firmar y publicar elección**.
4. Aparece como **Pendiente**. En el panel de red, pulsa **Minar** en nodo-5001.
5. El aviso muestra cuántos intentos tomó el nonce. Los 3 nodos suben de altura con la misma punta.

## 4. Ver un bloque (Métodos de verificación)

1. Pestaña **Cadena** → clic en el último bloque.
2. El navegador rearma el encabezado y recalcula el doble SHA-256 por su cuenta: coincide y está por debajo del objetivo.

## 5. Votar de forma anónima (Técnica adicional: firma de anillo · Solución del problema)

1. **Elecciones** → clic en la elección.
2. **ana** vota **Planilla Azul** → **Firmar con anillo de 5 y votar**. Señala: recibo (txid), imagen de clave y "1 de 5".
3. **beto** vota **Planilla Verde**; **carla** vota **Planilla Azul**.
4. Copia el txid del último voto (lo usarás en el paso 7).

## 6. Doble voto (Métodos de verificación)

1. **ana** intenta votar otra vez → se rechaza con **DOBLE VOTO**: la imagen de clave es la misma aunque la firma no revela quién es.
2. **Minar** en nodo-5001. La participación sube a 3 de 5.
3. Opcional: **beto** + contraseña → **¿Ya voté?** → "Ya votaste: está confirmado en la cadena".

## 7. Recibo de voto (Agregado particular)

1. Pestaña **Recibo de voto** → pega el txid → **Verificar recibo**.
2. El navegador recalcula el camino de Merkle con `crypto.subtle` y la raíz **coincide**: el votante comprueba su voto sin confiar en el nodo.

## 8. Cerrar la elección (Solución del problema de principio a fin)

1. **Elecciones** → en **Cerrar la elección**, prueba primero con **ana**: se rechaza (solo la autoridad puede).
2. Ahora con **autoridad** → **Firmar cierre (ECDSA)** → **Minar**.
3. Aparecen los resultados (Azul 2, Verde 1), calculados por cada nodo desde la cadena.

## 9. Respaldo con Shamir (técnica complementaria)

1. Pestaña **Respaldo Shamir** → billetera **autoridad**, `demo-1234`, t = 3, n = 5 → **Generar partes**.
2. **Copiar 3 partes al azar a la recuperación**.
3. Nombre nuevo **que no exista todavía** (por ejemplo `autoridad_respaldo1`; `autoridad_recuperada` ya existe), contraseña nueva de 8 caracteres o más → **Reconstruir billetera**.
4. La dirección coincide con la original.

## 10. Laboratorio de ataques (Métodos de verificación · Consenso · Distribución · Agregado particular)

Para el voto del intruso hace falta una elección **abierta**: créala antes de cerrar la del paso 8, o publica otra rápida (pasos 3.1 a 3.5).

1. **Alterar datos** → la auditoría marca el bloque y los siguientes como inválidos; en unos 3 s el nodo se repara solo con la copia de sus pares (ver **Actividad**).
2. **Voto de un intruso**: elige la elección abierta → **Intentar voto falso** → "firma de anillo inválida: el voto no proviene del padrón".
3. **Enviar bloque falso** → rechazado por no cumplir la prueba de trabajo.
4. **Partición de red** → **Ejecutar escenario**: nodo-5003 se aísla, se bifurca la cadena y al reconectarse adopta la de más trabajo acumulado.

## 11. Cierre

1. **Cadena** → **Verificar cadena completa** → "Cadena íntegra".
2. Opcional, en otra terminal: `py -m unittest discover -s tests` → 43 pruebas OK.

## Si algo falla

| Problema | Solución |
|---|---|
| `Address already in use` al levantar la red | Ya hay otra red abierta: ciérrala con Ctrl + C en su ventana. |
| "Billetera bloqueada" | Se equivocó la contraseña 5 veces: espera 30 segundos. |
| El recibo dice que no está en la cadena | El voto sigue pendiente: mina un bloque y vuelve a verificar. |
| Un nodo aparece "Sin respuesta" | Cierra la red con Ctrl + C y vuelve a correr `py run_network.py`. |
