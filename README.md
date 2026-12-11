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

## Firma de una orden

El operador firma con SHA256withRSA, usando la llave privada de su `.p12`, un contenido fijo. El Core arma el mismo contenido con los datos que recibe, calcula él mismo el SHA-256 de cada documento y verifica la firma con la llave pública del usuario (ver `sql/LEEME.md`, sección "Llaves públicas"). Si un solo byte difiere, la firma no se verifica.

1. Cada elemento se pasa a bytes UTF-8 y luego a Base64 estándar, con relleno `=`.
2. Los elementos se unen con `\n`, sin salto al final, y el resultado se firma como bytes ASCII.
3. Van en este orden: `securevault-order-v1`, folio, monto, beneficiario, descripción y `createdAt`; luego, por cada documento y en el orden en que se envían, su nombre y su SHA-256 en hexadecimal minúsculo.

| Campo | Regla |
|---|---|
| Folio | UUID en minúsculas, lo genera el cliente |
| Monto | Hasta 8 enteros y 2 decimales, mayor que cero. Se firma siempre con 2 decimales: `1500` se firma como `1500.00` |
| Beneficiario | `^\p{L}[\p{L} .,\-]{2,99}$` |
| Descripción | `^[\p{L}\d][\p{L}\d .,;:()/\-\n]{4,499}$`; los saltos de línea son `\n`, nunca `\r\n` |
| `createdAt` | UTC con milisegundos, como `2026-12-11T17:00:00.000Z` |
| Documentos | De 1 a 3, PDF, PNG o JPEG, 2 MiB entre todos |
| Nombre de documento | De 1 a 100 caracteres, sin `\ / : * ? " < > \|`, sin caracteres de control, de formato o invisibles, y sin más espacios que el normal; no empieza ni termina con punto o espacio. Los nombres de una orden son distintos entre sí, sin importar mayúsculas |
| Firma | Base64 estándar de los bytes de la firma (256 bytes con RSA-2048) |

`SignedOrderContentTest` trae un ejemplo completo con el contenido exacto que se firma.

## Crear una orden (`CREATE_ORDER`)

Solo para el rol OPERADOR. Además de `action` y `token`, la petición lleva:

| Campo | Contenido |
|---|---|
| `folio`, `amount`, `beneficiary`, `description`, `createdAt` | Texto JSON con las reglas de la tabla anterior. `amount` va entre comillas: `"1500"` |
| `documents` | Arreglo de 1 a 3 objetos `{"name": ..., "content": ...}`, con `content` en Base64 |
| `requesterSignature` | La firma en Base64 |

- El Base64 es el estándar con relleno `=`, sin saltos de línea. Otra forma de escribir los mismos bytes se rechaza.
- `createdAt` debe estar a 5 minutos o menos de la hora del Core.
- Respuesta: `{"status":"OK","data":{"message":"ORDER_CREATED","folio":"..."}}`.

| Código | Cuándo |
|---|---|
| 100 | Token inválido, revocado o de una cuenta que cambió |
| 200 | El rol no es OPERADOR |
| 300 | Un campo no cumple su regla, el folio ya existe o `createdAt` está fuera de rango |
| 400 | La firma no se verifica con la llave pública del usuario; el Core cierra la conexión |
| 500 | El usuario no tiene llave pública cargada, o falló la base o la bitácora |
