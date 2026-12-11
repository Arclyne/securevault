# SecureVault

Sistema distribuido de gestión y autorización de órdenes financieras críticas con seguridad nativa (Confianza Cero).

Java JDK 8 · JavaFX · Sockets TCP/IP · MySQL.

| Carpeta | Módulo |
|---|---|
| `SecureVault-Cliente` | Cliente visual JavaFX (Operador, Autorizador, Auditor) |
| `SecureVault-Consola` | Proxy / Firewall de aplicación (consola) |
| `SecureVault-Core` | Servidor central (consola + JDBC) |
| `sql` | Script de base de datos MySQL con datos |

Los secretos (PSK, contraseñas de BD, llaves privadas) nunca se suben al repositorio: se leen de variables de entorno o de archivos locales ignorados por git.

## Variables de entorno del Core

| Variable | Contenido |
|---|---|
| `SV_DB_PASSWORD` | Contraseña de `securevault_app`; la imprime `sql/securevault.sql` (ver `sql/LEEME.md`) |
| `SV_KEYSTORE_PASSWORD` | Contraseña del keystore PKCS12 del Core |
| `SV_PROXY_PSK` | Llave HMAC-SHA256 compartida con el proxy: 32 bytes o más, en Base64 |
| `SV_LOG_KEY` | Llave HMAC-SHA256 de la cadena de la bitácora: 32 bytes o más, en Base64 |
| `SV_TOKEN_KEY` | Llave HMAC-SHA256 del token de sesión: 32 bytes o más, en Base64 |
| `SV_DATA_KEY` | Llave AES-256 de los campos cifrados en MySQL: exactamente 32 bytes, en Base64 |

Cada llave se genera aparte:

```
openssl rand -base64 32
```

En Windows sin OpenSSL, desde PowerShell:

```
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
```

- Las cuatro llaves deben ser distintas: el Core no arranca si dos son iguales.
- Si se pierde `SV_DATA_KEY`, los campos cifrados en MySQL ya no se pueden leer. Si se pierde `SV_LOG_KEY`, la bitácora ya no se puede verificar.
- El Core necesita JDK 8u161 o posterior, que permite llaves AES de 256 bits.
- El LOGIN pide además un código TOTP. Los secretos de los usuarios se generan con `SV_DATA_KEY` (ver `sql/LEEME.md`, sección "Secretos TOTP").

## Conexión con el proxy

El Core solo atiende al proxy (`SecureVault-Consola`): por TLS y con cada petición en un sobre firmado con HMAC-SHA256. En la computadora del Core:

1. Crear el keystore TLS del Core con el `keytool` del mismo JDK 8 que corre el Core. keytool pide la contraseña, que después va en `SV_KEYSTORE_PASSWORD`:

   ```
   keytool -genkeypair -alias securevault-core -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname "CN=SecureVault-Core" -validity 365 -storetype PKCS12 -keystore core.p12
   keytool -exportcert -rfc -alias securevault-core -storetype PKCS12 -keystore core.p12 -file core.cer
   ```

2. `core.p12` se queda en la computadora del Core: no se sube ni se copia. `core.cer` trae solo la llave pública y se pasa a la computadora del proxy, que arma con él `core-trust.p12` (ver `SecureVault-Consola/LEEME.md`). El proxy confía solo en ese certificado y no revisa el nombre ni la IP, así que un cambio de IP no obliga a crearlo otra vez.
3. En `config.properties`:
   - `server.host`: la IP de la red local de la computadora del Core, por ejemplo `192.168.1.20`. `127.0.0.1` solo sirve si el proxy corre en la misma computadora.
   - `server.port`: el mismo valor que `core.port` en el proxy (9443).
   - `proxy.access.key.id`: el mismo valor que en el proxy (`proxy-01`).
4. `SV_PROXY_PSK` lleva la misma llave en el Core y en el proxy. Se genera una sola vez y se pasa a la otra computadora sin escribirla en archivos del repo ni en el chat. Si no coincide, el Core responde 400 (`Invalid HMAC signature`) a todo.
5. Los relojes del Core y del proxy no pueden diferir más de 30 s (`proxy.max.clock.skew.seconds`).
6. La primera vez que el Core escucha en la red, Windows pregunta si deja pasar a Java: se permite solo en red privada. Conviene una regla de entrada que deje llegar al puerto 9443 solo desde la IP del proxy.

En la bitácora, `ip_origen` es la IP de quien abre la conexión con el Core, o sea la del proxy, no la del cliente.

## Firma de una orden

El operador firma con SHA256withRSA y su llave privada RSA (el cliente usa 3072 bits; el Core acepta de 2048 a 4096) este texto, en UTF-8:

```
folio|monto|beneficiario|descripcion|hash1[|hash2|hash3]
```

- Los campos van separados por `|`, sin espacios y sin `|` al final.
- Lleva un hash por documento: el SHA-256 de sus bytes en hexadecimal minúsculo, en el orden en que los documentos van en `documents`. Con un documento queda `folio|monto|beneficiario|descripcion|hash`.
- No se firman `createdAt` ni los nombres de los documentos. La fecha la pone el reloj del Core al recibir la orden. Un nombre va cifrado y ligado a su orden, así que quien solo tenga acceso a la base no puede cambiarlo sin que se note; quien altere la petición antes de que llegue al Core sí puede. `fecha_creacion` se puede cambiar en la base sin que se detecte. El autorizador debe guiarse por el contenido y el hash de cada documento, no por su nombre ni por la fecha.
- El Core arma el mismo texto con los datos que recibe, calcula él mismo el SHA-256 de cada documento y verifica la firma con la llave pública del usuario (ver `sql/LEEME.md`, sección "Llaves públicas"). Nunca usa un texto firmado que mande el cliente. Si un solo byte difiere, la firma no se verifica.

| Campo | Regla |
|---|---|
| Folio | UUID en minúsculas, lo genera el cliente |
| Monto | Hasta 8 enteros y 2 decimales, mayor que cero. Se firma siempre con 2 decimales: `1500` se firma como `1500.00` |
| Beneficiario | `^\p{L}[\p{L} .,\-]{2,99}$`, después de normalizar a NFC. Los límites cuentan caracteres ya normalizados |
| Descripción | `^[\p{L}\d][\p{L}\d .,;:()/\-\n]{4,499}$`, después de cambiar `\r\n` por `\n` y normalizar a NFC. Los límites cuentan caracteres ya normalizados. Un `\r` suelto se rechaza |
| Documentos | De 1 a 3, PDF, PNG o JPEG, 2 MiB entre todos |
| Nombre de documento | De 1 a 100 caracteres, sin `\ / : * ? " < > \|`, sin caracteres de control, de formato o invisibles, y sin más espacios que el normal; no empieza ni termina con punto o espacio. Los nombres de una orden son distintos entre sí, sin importar mayúsculas ni la forma de los acentos (se comparan en NFC). El nombre se guarda tal como llega, sin normalizar |
| Firma | Base64 estándar de los bytes de la firma (384 bytes con RSA-3072) |

Ningún campo admite `|` (U+007C). Antes de validar, verificar la firma y guardar, el Core cambia `\r\n` por `\n` en la descripción y normaliza el beneficiario y la descripción con `Normalizer.normalize(texto, Normalizer.Form.NFC)`. El cliente debe hacer lo mismo y firmar el valor ya normalizado. Si firma otra forma de los mismos acentos, la firma no se verifica: el Core responde 400 y cierra la conexión, no 300.

En el beneficiario y la descripción el Core además:

- Rechaza un texto de más de 1500 caracteres antes de normalizarlo (`CanonicalText.MAX_RAW_LENGTH`), para que una entrada enorme no lo tenga ocupado normalizando.
- Rechaza, ya normalizado, las letras modificadoras (`\p{Lm}`, como `ʼ`), las letras de clic U+01C0 a U+01C3 (`ǀ` se ve igual que `|`), los rellenos invisibles U+115F, U+1160 y U+3164, las ligaduras U+FB00 a U+FB4F y las formas de ancho completo y medio U+FF00 a U+FFEF.
- Al leer una orden guardada (`LIST_PENDING_ORDERS` y `GET_ORDER`) exige que el monto, el beneficiario y la descripción estén ya en su forma normalizada; si no, la trata como alterada.

Ejemplo de `SignedOrderContentTest` (la descripción lleva un `\n` entre `12` y `marzo`):

```
3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71|1500.00|José Pérez|Pago de factura 12
marzo|479ce52af8bf5413eb1b9f8e6dda3420103cccd60aee1d7822dcb2e8e63c17fa
```

`TestOrders.FIXED_SIGNATURE` es la firma de ese texto y se verifica con `SecureVault-Core/src/test/resources/certificates/operador1.cer` (RSA-3072). La llave privada de prueba no se guardó.

Con dos documentos, el texto de la misma orden es:

```
3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71|1500.00|José Pérez|Pago de factura 12
marzo|479ce52af8bf5413eb1b9f8e6dda3420103cccd60aee1d7822dcb2e8e63c17fa|65a7fff4b8a29049ce83214f49bbe322c28957206bfd5adc139b0a46c59d5668
```

El primer documento es el texto ASCII `%PDF-1.7 SecureVault test document`; el segundo, los 8 bytes `89 50 4E 47 0D 0A 1A 0A` seguidos del texto ASCII ` test image`. Este caso no tiene firma fija: sirve para comparar el texto.

Las órdenes guardadas con el formato anterior (`securevault-order-v1`) ya no se verifican y el Core las reporta como alteradas. Si la base tiene órdenes de antes de este cambio, se recarga `sql/securevault.sql`.

## Crear una orden (`CREATE_ORDER`)

Solo para el rol OPERADOR. Además de `action` y `token`, la petición lleva:

| Campo | Contenido |
|---|---|
| `folio`, `amount`, `beneficiary`, `description` | Texto JSON con las reglas de la tabla anterior. `amount` va entre comillas: `"1500"` |
| `documents` | Arreglo de 1 a 3 objetos `{"name": ..., "content": ...}`, con `content` en Base64 |
| `requesterSignature` | La firma en Base64 |

- El Base64 es el estándar con relleno `=`, sin saltos de línea. Otra forma de escribir los mismos bytes se rechaza.
- No se envía `createdAt`: el Core pone la fecha con su reloj al recibir la orden. Si la petición lo trae, se ignora.
- La firma no caduca. Una orden firmada que nunca se guardó (por ejemplo, porque falló la base) la puede enviar después quien tenga esos bytes y un token vigente del mismo operador. Una vez guardada, su folio ya no se acepta otra vez.
- Respuesta: `{"status":"OK","data":{"message":"ORDER_CREATED","folio":"..."}}`.

| Código | Cuándo |
|---|---|
| 100 | Token inválido, revocado o de una cuenta que cambió |
| 200 | El rol no es OPERADOR |
| 300 | Un campo no cumple su regla o el folio ya existe |
| 400 | La firma no se verifica con la llave pública del usuario; el Core cierra la conexión |
| 500 | El usuario no tiene llave pública cargada, o falló la base o la bitácora |

## Órdenes pendientes (`LIST_PENDING_ORDERS`)

Solo para el rol AUTORIZADOR. La petición lleva solo `action` y `token`.

- Respuesta: `{"status":"OK","data":{"orders":[{"folio":"...","requester":"operador1","amount":"1500.00","createdAt":"..."}],"skipped":0}}`.
- Toma las 100 órdenes pendientes más antiguas, de la más vieja a la más nueva.
- Solo descifra el monto. La firma se verifica al pedir el detalle.
- Una orden cuyo resumen no pasa la revisión (folio o usuario inválido, monto que no se descifra o no está en su forma normalizada) no se lista. Se registra `ORDEN_ALTERADA` en la bitácora con su folio y la causa, y `skipped` dice cuántas se omitieron; las demás sí se listan. Las omitidas cuentan dentro de las 100.
- Si el folio guardado no es un UUID válido, en la bitácora se escribe `base64:` seguido de su Base64, para que no se pueda meter texto en el detalle.

## Detalle de una orden (`GET_ORDER`)

Solo para el rol AUTORIZADOR. Además de `action` y `token`, la petición lleva `folio`. La respuesta, dentro de `data`:

| Campo | Contenido |
|---|---|
| `folio`, `amount`, `beneficiary`, `description`, `createdAt` | Como los guardó el Core; `amount` siempre con 2 decimales. Van firmados todos menos `createdAt` |
| `requester` | Usuario que creó la orden |
| `status` | `PENDIENTE`, `APROBADA` o `RECHAZADA` |
| `documents` | Arreglo de objetos `{"name": ..., "hash": ..., "content": ...}` en el orden en que se firmaron; `hash` es el SHA-256 en hexadecimal minúsculo y `content` va en Base64. `name` no va firmado |
| `requesterSignature` | La firma del operador en Base64 |
| `requesterPublicKey` | La llave pública actual del operador (X.509 SubjectPublicKeyInfo, DER) en Base64, para que el cliente también verifique la firma |

Antes de responder, el Core descifra cada campo, recalcula el SHA-256 de cada documento y verifica la firma del operador con su llave pública. Devuelve la orden en cualquier estado, no solo pendiente.

Errores de las dos acciones:

| Código | Cuándo |
|---|---|
| 100 | Token inválido, revocado o de una cuenta que cambió |
| 200 | El rol no es AUTORIZADOR |
| 300 | `folio` falta o no es un UUID en minúsculas, o no hay una orden con ese folio |
| 400 | Solo en `GET_ORDER`: la orden no pasa la revisión de integridad. Un campo no se descifra o no está en su forma normalizada, el estado no es válido, un documento falta o no coincide con su hash, el operador ya no tiene su llave o la firma no se verifica. Se registra `ORDEN_ALTERADA` en la bitácora y el Core cierra la conexión |
| 500 | Falló la base o el descifrado, o no se pudo escribir `ORDEN_ALTERADA` en la bitácora. En `GET_ORDER`, si falla esa bitácora, el Core además cierra la conexión |

Límites conocidos:

- La lista no verifica la firma: `requester` y `createdAt` no van cifrados ni firmados. Quien pueda escribir en la base puede cambiar el solicitante o la fecha que muestra la lista, o sacar una orden de las 100 que se toman. Un cambio de solicitante se detecta al pedir el detalle, porque la firma ya no se verifica con la llave del otro usuario; uno de fecha no se detecta.
- `requesterPublicKey` sale de la misma base que la firma. Que el cliente verifique la firma protege el tramo entre el Core y el cliente, no contra quien pueda cambiar `usuarios.llave_publica`.
- Si un operador se queda sin llave o con una que no se lee, sus órdenes se reportan como alteradas. Hoy una llave solo se cambia recargando la base; si algún día se permite cambiarla, las órdenes firmadas con la anterior dejarían de verificarse.
- `status` no va firmado ni cifrado.

## Autorizar o rechazar una orden (`DECIDE_ORDER`)

Solo para el rol AUTORIZADOR (E-06). Además de `action` y `token`, la petición lleva:

| Campo | Contenido |
|---|---|
| `folio` | El folio de la orden, como en `GET_ORDER` |
| `decision` | `APROBADA` o `RECHAZADA` |
| `decidedAt` | Fecha y hora UTC con milisegundos, con el formato de `createdAt`: `2026-12-11T17:05:00.123Z` |
| `totpCode` | Un código TOTP nuevo de 6 dígitos |
| `authorizerSignature` | La firma del autorizador en Base64 |

El autorizador firma con SHA256withRSA y su llave privada, en UTF-8, este texto:

```
solicitante|folio|monto|beneficiario|descripcion|hash1[|hash2|hash3]|DECISION|decidedAt
```

- `solicitante` es el campo `requester` de `GET_ORDER`.
- Lo que va de `folio` hasta el último hash es exactamente el texto que firmó el operador (ver "Firma de una orden").
- `DECISION` es `APROBADA` o `RECHAZADA`, y `decidedAt` es el mismo valor que se manda en la petición.

Ejemplo: `operador1|3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71|1500.00|José Pérez|Pago de factura 12\nmarzo|479ce52a…17fa|APROBADA|2026-12-11T17:05:00.123Z`.

Orden de las revisiones del Core:

1. `decidedAt` debe estar a 120 s o menos del reloj del Core.
2. Revisión de solo lectura:
   - la cuenta sigue igual, el token no está revocado y el usuario tiene llave pública;
   - la orden existe, pasa la revisión de integridad de `GET_ORDER` y está `PENDIENTE`;
   - el autorizador no es el solicitante (E-05);
   - la firma del autorizador se verifica.
   Si algo falla aquí, no se gasta el código TOTP.
3. El código TOTP, con el anti-reuso y el bloqueo del login. Un código equivocado cuenta como intento fallido; uno correcto que ya se usó (por ejemplo, en el login de ese mismo paso de 30 s) no cuenta, pero se rechaza. Si la cuenta no existe, queda bloqueada o está inactiva, el Core también revoca el token de esa petición.
4. En una sola transacción con la bitácora: se repite la revisión 2 y se guarda la decisión con `UPDATE … WHERE estado = 'PENDIENTE' AND solicitante_id <> autorizador`. `fecha_decision` guarda `decidedAt`.

Respuesta: `{"status":"OK","data":{"message":"ORDER_DECIDED","folio":"...","status":"APROBADA","decidedAt":"..."}}`.

En la bitácora queda `ORDEN_APROBADA` u `ORDEN_DENEGADA` con el folio y `decidedAt`. `ORDEN_DENEGADA` es el dictamen que deja la orden en `RECHAZADA`; no confundir con `ORDEN_RECHAZADA`, que es una creación de orden que el Core no aceptó.

Qué entrada deja cada rechazo:

| Caso | Entrada |
|---|---|
| `decidedAt` fuera del margen, orden inexistente o ya decidida, autorizador = solicitante, firma inválida, TOTP no aceptado, falla de la base al revisar, confirmar o guardar | `DICTAMEN_RECHAZADO` con usuario, razón y folio |
| La orden no pasa la revisión de integridad (antes o dentro de la transacción) | `ORDEN_ALTERADA` con el tipo de alteración |
| Token inválido, revocado o de una cuenta que cambió | `SESION_RECHAZADA` |
| El rol no es AUTORIZADOR | `PERMISO_DENEGADO` |
| Un campo falta o no cumple su formato | `PETICION_RECHAZADA` (como en `CREATE_ORDER`) |

Si la revocación del token falla después de un bloqueo, la razón termina en `_SESSION_NOT_REVOKED`.

| Código | Cuándo |
|---|---|
| 100 | Token inválido, revocado o de una cuenta que cambió; o el código TOTP no se aceptó. La razón (`BAD_TOTP`, `CODE_ALREADY_USED`, `LOCKED`, `ACCOUNT_LOCKED`, `INACTIVE`, `UNKNOWN_USER`, `UNREADABLE_TOTP_SECRET`) solo queda en la bitácora; el cliente recibe 100 y debe pedir el código otra vez una sola vez y, si vuelve a fallar, regresar al login |
| 200 | El rol no es AUTORIZADOR, o el autorizador es el solicitante de la orden |
| 300 | Un campo falta o no cumple su formato, `decidedAt` está fuera del margen, no hay una orden con ese folio, o la orden ya no está `PENDIENTE` |
| 400 | La firma del autorizador no se verifica, o la orden no pasa la revisión de integridad (en ese caso se registra `ORDEN_ALTERADA`). El Core cierra la conexión |
| 500 | El autorizador no tiene llave pública cargada, o falló la base o la bitácora |

Límites conocidos:

- `decidedAt` no se compara con la fecha de creación de la orden. Con el margen de 120 s puede quedar hasta 120 s antes. La hora del Core queda en la bitácora.
- Al bloquearse la cuenta solo se revoca el token de esa petición. Otros tokens del mismo usuario siguen sirviendo para consultar, pero `DECIDE_ORDER` los rechaza mientras dure el bloqueo.
- Una firma de autorizador inválida responde 400 y cierra la conexión, igual que en `CREATE_ORDER`.
- Al leer una orden ya decidida, todavía no se verifica `firma_autorizador`. Esa revisión le toca al auditor (T-07j).
- Una firma de un dictamen que no se guardó sigue siendo válida mientras `decidedAt` esté dentro del margen.

## Consultar la bitácora (`LIST_AUDIT_LOG`)

Solo el rol AUDITOR. La petición no lleva campos además del token.

Antes de leer, el Core registra `BITACORA_CONSULTADA` con el usuario y `limit=200`; si no puede registrarla, no devuelve nada (500). Después devuelve las últimas 200 filas de `bitacora_seguridad`, de la más nueva a la más vieja:

```json
{"status":"OK","data":{"entries":[{"id":42,"timestamp":"2026-12-11T17:01:02.345Z","user":"operador1","sourceIp":"192.168.10.30","action":"INICIO_SESION","result":"EXITO","detail":"...","previousHash":"...","currentHash":"..."}]}}
```

- `user` es `null` cuando la petición no tenía un usuario identificado.
- Esta acción solo muestra las filas; no revisa la cadena. La verificación de la cadena y de las órdenes es `VERIFY_INTEGRITY` (siguiente subfase). El cliente debe mostrar `detail`, `action` y `user` como texto plano y no presentar los hashes como verificados.

Límites conocidos:

- Solo se ven las 200 filas más nuevas, y la primera siempre es la propia consulta. Todavía no hay paginación.
- Cada consulta agrega una fila a la bitácora. Se acepta porque el cliente consulta solo cuando el auditor presiona el botón; no hay límite de frecuencia en el Core.
- Si alguien deja en MySQL una fila que no se puede leer (por ejemplo, una fecha inválida), la consulta completa responde 500. `VERIFY_INTEGRITY` deberá reportar esa fila como rota en lugar de fallar.

| Código | Cuándo |
|---|---|
| 100 | Token inválido, revocado o de una cuenta que cambió |
| 200 | El rol no es AUDITOR |
| 500 | Falló la base o no se pudo registrar la consulta |

## Verificar la integridad de la bitácora (`VERIFY_INTEGRITY`)

Solo el rol AUDITOR. La petición no lleva campos además del token. Es la alerta de la prueba E-36.

El Core recorre toda `bitacora_seguridad` desde el inicio, recalcula cada HMAC-SHA256 con `SV_LOG_KEY`, compara cada `hash_anterior` y revisa el ancla del archivo. No corrige nada; solo informa. Después registra `BITACORA_VERIFICADA` con el estado (`EXITO` solo si es `INTACT`; `FALLO` en cualquier otro caso).

```json
{"status":"OK","data":{"chain":{"status":"ENTRY_ALTERED","consistent":false,"brokenEntryId":12,"recorded":true}}}
```

| `status` | Significado | `consistent` |
|---|---|---|
| `INTACT` | Todas las filas y el ancla coinciden | `true` |
| `ANCHOR_BEHIND` | El ancla está exactamente una fila atrás (la ventana normal tras una caída) | `true` |
| `ENTRY_ALTERED` | La fila `brokenEntryId` se modificó, se insertó a mano o no se puede leer | `false` |
| `ENTRIES_MISSING_BEFORE` | La fila `brokenEntryId` es auténtica, pero se borraron filas justo antes de ella | `false` |
| `ENTRIES_MISSING_AT_END` | Se borraron filas del final | `false` |
| `ANCHOR_STALE` | El ancla apunta a una fila dos o más lugares atrás (por ejemplo, se restauró un ancla vieja) | `false` |
| `ANCHOR_MISSING` | Hay filas pero no hay archivo de ancla | `false` |

- `brokenEntryId` solo viene con `ENTRY_ALTERED` y `ENTRIES_MISSING_BEFORE`; en los demás casos es `null`.
- `recorded` dice si se pudo registrar `BITACORA_VERIFICADA`. Con una cadena rota al final el Core no puede agregar filas, así que devuelve el estado con `recorded:false` en lugar de un 500.
- El cliente debe mostrar una alerta con cualquier estado distinto de `INTACT`.
- La revisión se hace bajo el mismo candado que las escrituras de la bitácora, para que una escritura simultánea no cause una falsa alarma.

| Código | Cuándo |
|---|---|
| 100 | Token inválido, revocado o de una cuenta que cambió |
| 200 | El rol no es AUDITOR |
| 500 | Falló la base, no se pudo leer el ancla, o la cadena está bien y aun así no se pudo registrar la verificación |

Límites conocidos:

- Si se borran filas del final, se pierde el ancla o el ancla queda dos o más filas atrás, el Core rechaza toda escritura nueva en la bitácora. Como el login también escribe, el auditor no puede iniciar sesión para verlo; esa alerta solo aparece en el log de arranque del Core. La prueba E-36 (modificar una fila) sí llega al auditor.
- Se lee la tabla completa en cada verificación. Está bien para el tamaño de la demo; una tabla muy grande necesitaría leerla por partes.
- Después de una alteración no hay forma de reiniciar la cadena: cada verificación posterior reporta la misma primera ruptura.

### Revisión de las órdenes

En la misma respuesta, después de la cadena, el Core revisa cada fila de `ordenes` (de la más vieja a la más nueva) y no corrige nada:

1. Descifra monto, beneficiario, descripción y documentos con su AAD; revisa el SHA-256 de cada documento, la secuencia 1..3 y la firma del solicitante (la misma revisión de `GET_ORDER`).
2. Si la orden está `APROBADA` o `RECHAZADA`, revisa que quien decidió tenga rol AUTORIZADOR y no sea el solicitante, y verifica `firma_autorizador` con su llave pública sobre el texto de `DECIDE_ORDER`, usando el estado y `fecha_decision` guardados. Una orden `PENDIENTE` no debe tener ningún dato de dictamen.

```json
{"orders":[{"id":7,"folio":"3f2b8c1e-...","verdict":"CORRUPTA","reason":"AUTHORIZER_SIGNATURE_INVALID"}],"corruptOrders":1,"recordedOrders":1}
```

| `reason` | Qué se encontró |
|---|---|
| `UNREADABLE_FIELD` | Un campo cifrado no se descifra (se cambió el texto cifrado o se movió de columna) |
| `INVALID_VALUE` | Un valor descifrado o el estado no tienen el formato esperado, o el folio no es válido |
| `DOCUMENT_SEQUENCE` | Faltan documentos o los índices están salteados |
| `DOCUMENT_HASH_MISMATCH` | El SHA-256 guardado no coincide con el documento |
| `REQUESTER_KEY_UNAVAILABLE` / `INVALID_SIGNATURE` | Falta la llave del solicitante o su firma no se verifica |
| `DECISION_MISSING` | Orden decidida sin autorizador, firma o fecha de dictamen, o pendiente con alguno de esos datos |
| `AUTHORIZER_NOT_ALLOWED` | Quien decidió no tiene rol AUTORIZADOR o es el mismo solicitante |
| `AUTHORIZER_KEY_UNAVAILABLE` / `AUTHORIZER_SIGNATURE_INVALID` | Falta la llave del autorizador o su firma no coincide con el estado, la fecha o los datos de la orden |
| `UNREADABLE_ROW` | La fila no se pudo leer (por ejemplo, una fecha inválida); `folio` viene `null` |
| `ORDER_VANISHED` | La orden estaba en la lista y desapareció antes de leerla (el Core no tiene permiso de borrar órdenes) |

Cada orden `CORRUPTA` deja `ORDEN_ALTERADA` en la bitácora (con `id=N` en lugar del folio si la fila no se pudo leer). Si esa entrada no se puede escribir, se anota en el log del Core y la respuesta se entrega igual; `recordedOrders` dice cuántas sí se registraron. Si se pierde la conexión a la base a mitad de la revisión, la respuesta es 500 y no se registra nada.

Límites conocidos de esta parte:

- Una orden borrada por completo no se detecta, porque no queda nada que revisar. Un borrado sí deja huella si la orden ya aparecía en la bitácora (`ORDEN_CREADA` con su folio).
- Se hace una consulta por orden; está bien para el tamaño de la demo.
- Regresar una orden decidida a `PENDIENTE` borrando los tres datos del dictamen no se detecta aquí. Para eso habría que cruzar las órdenes con las entradas `ORDEN_CREADA`, `ORDEN_APROBADA` y `ORDEN_DENEGADA` de la bitácora.
- `fecha_creacion` no va firmada ni en el AAD, así que un cambio de esa fecha no se detecta.
- Las llaves públicas están en la misma base. Quien tenga permiso de cambiar `usuarios.llave_publica` (el usuario de la aplicación no lo tiene) podría poner su propia llave y falsificar firmas.
- Cada verificación vuelve a registrar `ORDEN_ALTERADA` por cada orden corrupta.
