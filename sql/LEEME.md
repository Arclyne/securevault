# Base de datos SecureVault

Se instala en la computadora del servidor (Core + MySQL). Requiere MySQL 8.0.18 o superior. Probado con `skip_name_resolve = ON` y `require_secure_transport = ON`, la configuración de MySQL 8.4 de Homebrew.

## MySQL solo en localhost

En `my.cnf` (macOS con Homebrew: `/opt/homebrew/etc/my.cnf`; Windows: `my.ini`), sección `[mysqld]`:

```
bind-address = 127.0.0.1
mysqlx-bind-address = 127.0.0.1
```

Reiniciar MySQL después del cambio.

## Cargar el script

```
mysql -u root -p < sql/securevault.sql
```

Se corre desde la terminal, en la carpeta del repo. `mysql` sin `-h` entra por el socket local, que es como `root@localhost` puede conectarse cuando `skip_name_resolve` está activo.

El script borra y vuelve a crear la base `securevault` y el usuario `securevault_app`. Al terminar imprime una tabla con la contraseña generada para `securevault_app` (columna `generated password`). Solo se muestra una vez: guardarla en la variable de entorno `SV_DB_PASSWORD` de la computadora del servidor. Si se pierde, volver a cargar el script.

## Migraciones

Si la base ya estaba cargada antes de un cambio al script, se aplican las migraciones que falten, en orden, en lugar de recargar todo:

```
mysql -u root -p < sql/migraciones/001-bitacora-hash-anterior-unico.sql
mysql -u root -p < sql/migraciones/002-orden-documentos.sql
mysql -u root -p < sql/migraciones/003-sin-update-llave-publica.sql
```

| Migración | Cambio |
|---|---|
| `001-bitacora-hash-anterior-unico.sql` | `UNIQUE` en `hash_anterior` de `bitacora_seguridad`, para que la cadena no se bifurque |
| `002-orden-documentos.sql` | Hasta 3 documentos por orden en `orden_documentos`; quita las columnas `documento_*` de `ordenes` y exige el folio en minúsculas |
| `003-sin-update-llave-publica.sql` | Quita a `securevault_app` el UPDATE sobre `usuarios.llave_publica`: las llaves solo se cargan como `root` |

La 002 borra las columnas de documento de `ordenes`, así que se detiene sin cambiar nada si ya hay órdenes guardadas; en ese caso se recarga `securevault.sql` completo. Se puede volver a correr: lo que ya está aplicado lo salta. La 003 también se puede repetir, pero usa `REVOKE IF EXISTS`, que pide MySQL 8.0.30 o superior.

El cambio al texto que firma el operador (`folio|monto|beneficiario|descripcion|hashes`, sin `createdAt` ni nombres de documento) no tiene migración: no cambia las tablas, pero las órdenes firmadas con el formato anterior ya no se verifican y el Core las reporta como alteradas. Si la base tiene órdenes de antes de ese cambio, se recarga `securevault.sql` completo.

## Tablas

| Tabla | Contenido |
|---|---|
| `roles` | OPERADOR, AUTORIZADOR, AUDITOR |
| `usuarios` | hash PBKDF2WithHmacSHA256 con sal e iteraciones, rol, llave pública RSA, secreto TOTP cifrado, intentos fallidos y bloqueo |
| `ordenes` | folio, monto, beneficiario y descripción cifrados con AES; firmas SHA256withRSA del solicitante y del autorizador; estado |
| `orden_documentos` | hasta 3 documentos por orden: nombre y contenido cifrados con AES, hash SHA-256 en claro para el auditor |
| `tokens_revocados` | `jti` de tokens cerrados antes de expirar |
| `bitacora_seguridad` | eventos con cadena SHA-256 (`hash_anterior`, `hash_actual`) |

Reglas dentro de la base:

- `ck_ordenes_segregacion`: el autorizador nunca puede ser el solicitante.
- `ck_ordenes_decision`: una orden pendiente no tiene autorizador ni firma; una decidida tiene los tres datos.
- `ck_ordenes_folio`: el folio es un UUID en minúsculas. La colación `utf8mb4_0900_ai_ci` no distingue mayúsculas, y el folio forma parte de los datos asociados del cifrado.
- `orden_documentos`: la llave primaria (`orden_id`, `indice`) y `ck_orden_documentos_indice` (de 1 a 3) limitan cada orden a 3 documentos como máximo; `ck_orden_documentos_hash` exige el SHA-256 en hexadecimal minúsculo. La base no impide una orden sin documentos ni índices salteados: eso lo revisa el Core al crear, decidir y verificar la orden.
- Cada campo cifrado va ligado a su tabla, columna y fila (AES-GCM con datos asociados). Para los documentos la fila es `<folio>/<indice>`: un documento copiado a otro índice u otra orden ya no se descifra.
- Nombres de usuario solo `a-z`, `0-9`, `.` y `_`, de 3 a 30 caracteres.

## Usuario de menor privilegio `securevault_app`

| Tabla | Permisos |
|---|---|
| `roles` | SELECT |
| `usuarios` | SELECT; UPDATE solo en contraseña, TOTP, intentos y bloqueo (nunca en la llave pública) |
| `ordenes` | SELECT, INSERT; UPDATE solo en `estado`, `autorizador_id`, `firma_autorizador`, `fecha_decision` |
| `orden_documentos` | SELECT, INSERT |
| `tokens_revocados` | SELECT, INSERT |
| `bitacora_seguridad` | SELECT, INSERT |

La cuenta es `'securevault_app'@'127.0.0.1'` con `REQUIRE SSL`: solo entra por TCP desde la misma computadora y con la conexión cifrada. El Core debe usar `127.0.0.1` (no `localhost`) en la URL JDBC:

```
jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED
```

No tiene DELETE en ninguna tabla, ni UPDATE en la bitácora, ni puede cambiar el rol de un usuario o los datos firmados de una orden.

## Usuarios de prueba

| Usuario | Rol | Contraseña |
|---|---|---|
| operador1 | OPERADOR | `Operador1#2026` |
| operador2 | OPERADOR | `Operador2#2026` |
| autorizador1 | AUTORIZADOR | `Autorizador1#2026` |
| autorizador2 | AUTORIZADOR | `Autorizador2#2026` |
| auditor1 | AUDITOR | `Auditor1#2026` |

Contraseñas solo para la demostración. La llave pública se registra desde el cliente la primera vez que el usuario entra. El script no trae secretos TOTP, porque se cifran con `SV_DATA_KEY`, que no se guarda en el repositorio: hasta cargarlos, el LOGIN rechaza a todos los usuarios.

## Secretos TOTP

El LOGIN pide un código de 6 dígitos (RFC 6238: HMAC-SHA1, pasos de 30 s, se acepta un paso antes o después). Los secretos se generan en la computadora del servidor, con `SV_DATA_KEY` definida (la misma que usará el Core). Desde `SecureVault-Core`:

```
mvn -B compile org.codehaus.mojo:exec-maven-plugin:3.5.0:java "-Dexec.mainClass=mx.uv.fei.securevault.core.provisioning.Provisioner" "-Dexec.args=../sql/totp-usuarios.sql ../totp-secretos.txt operador1 operador2 autorizador1 autorizador2 auditor1"
```

Y desde la carpeta del repo:

```
mysql -u root -p < sql/totp-usuarios.sql
```

- `sql/totp-usuarios.sql` trae cada secreto cifrado con AES-256-GCM y ligado al nombre de usuario. Solo sirve con esa `SV_DATA_KEY`.
- `totp-secretos.txt` trae, por usuario, el secreto en Base32 y la URI `otpauth://` para darlo de alta en una app autenticadora (Google Authenticator, Microsoft Authenticator, Aegis). Se entrega a cada usuario por fuera del sistema y después se borra.
- Los dos archivos están en `.gitignore`. El programa no los sobrescribe: para generar otros, primero se borran.
- Cada carga del archivo invalida los secretos anteriores. Volver a cargar `securevault.sql` los borra todos.
- La hora del servidor y la del celular deben estar sincronizadas.

## Llaves públicas

El operador firma cada orden con SHA256withRSA y el autorizador firma su dictamen. La llave privada de cada usuario vive solo en su keystore PKCS12 (`<usuario>.p12`), en la computadora del cliente. El Core guarda la llave pública en `usuarios.llave_publica` y verifica las firmas con ella. El cliente usa llaves RSA de 3072 bits; el Core acepta de 2048 a 4096.

Por cada operador y autorizador, en la computadora del cliente (keytool pide la contraseña del keystore; no se escribe en la línea de comandos):

```
keytool -genkeypair -alias operador1 -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname "CN=operador1, OU=SecureVault" -validity 365 -storetype PKCS12 -keystore operador1.p12
keytool -exportcert -alias operador1 -storetype PKCS12 -keystore operador1.p12 -file operador1.cer
```

Los `.cer` traen solo la llave pública y se copian a la computadora del servidor. Desde `SecureVault-Core`, con los `.cer` en la carpeta del repo:

```
mvn -B compile org.codehaus.mojo:exec-maven-plugin:3.5.0:java "-Dexec.mainClass=mx.uv.fei.securevault.core.provisioning.PublicKeyProvisioner" "-Dexec.args=../sql/llaves-usuarios.sql ../operador1.cer ../operador2.cer ../autorizador1.cer ../autorizador2.cer"
```

Y desde la carpeta del repo:

```
mysql -u root -p < sql/llaves-usuarios.sql
```

- Cada archivo se llama `<usuario>.cer`, en DER o en PEM (`keytool -exportcert -rfc`). El certificado debe estar vigente, estar firmado por su propia llave (el `.cer` que exporta keytool) y tener `CN=<usuario>`: un `.cer` renombrado a otro usuario se rechaza.
- El programa rechaza llaves que no sean RSA, que midan menos de 2048 o más de 4096 bits, o con exponente par o menor a 65537, y si un certificado falla no escribe nada. Tampoco sobrescribe `llaves-usuarios.sql`: para generarlo otra vez, primero se borra.
- La SQL solo llena llaves vacías: no reemplaza la llave de un usuario que ya tiene una, porque las órdenes firmadas con la anterior dejarían de verificarse. Al final muestra una fila por usuario con `llave_cargada = 1`; un 0 indica que el usuario ya tenía otra llave, y si falta la fila, el usuario no existe. Para cambiar una llave se recarga `securevault.sql`.
- `securevault_app` no tiene UPDATE sobre `llave_publica`, así que ni el Core puede cambiarla.
- `sql/llaves-usuarios.sql` está en `.gitignore`: solo sirve con los `.p12` de esa computadora. Los `.p12` nunca se suben al repositorio ni salen de la computadora del usuario.
- Volver a cargar `securevault.sql` borra las llaves.

## Pruebas con MySQL y demostración

Las pruebas `*DatabaseTest` del Core se corren solo si `SV_DB_PASSWORD` está definida (las de la bitácora piden además `SV_LOG_KEY`); sin ella se omiten. Escriben en la base con `securevault_app`, que no puede borrar, así que dejan órdenes de prueba, tokens revocados y filas de bitácora. Antes de la demostración:

1. Recargar `securevault.sql` y guardar la contraseña nueva en `SV_DB_PASSWORD`.
2. Volver a cargar los secretos TOTP y las llaves públicas (secciones anteriores).
3. Borrar el archivo ancla de la bitácora (`security.log.anchor.file` en `config.properties`), porque la cadena vuelve a empezar vacía.

## Comprobar permisos

```
mysql -h 127.0.0.1 -u securevault_app -p securevault -e "DELETE FROM bitacora_seguridad"
```

Debe responder `DELETE command denied`.

## IntelliJ (Database Explorer)

Con `skip_name_resolve` activo, `root` en `localhost:3306` falla con `Host '127.0.0.1' is not allowed`, porque `root@localhost` solo vale por socket. En el data source de IntelliJ:

- Para `root`: Connection type **Unix Socket**, socket `/tmp/mysql.sock` (Homebrew).
- Para `securevault_app`: Connection type **default**, Host `127.0.0.1`, Port `3306`, y en la pestaña SSH/SSL activar **Use SSL** con modo `REQUIRE`.
