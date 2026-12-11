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

Si la base ya estaba cargada antes de un cambio al script, se aplica la migración en lugar de recargar todo:

```
mysql -u root -p < sql/migraciones/001-bitacora-hash-anterior-unico.sql
```

| Migración | Cambio |
|---|---|
| `001-bitacora-hash-anterior-unico.sql` | `UNIQUE` en `hash_anterior` de `bitacora_seguridad`, para que la cadena no se bifurque |

## Tablas

| Tabla | Contenido |
|---|---|
| `roles` | OPERADOR, AUTORIZADOR, AUDITOR |
| `usuarios` | hash PBKDF2WithHmacSHA256 con sal e iteraciones, rol, llave pública RSA, secreto TOTP cifrado, intentos fallidos y bloqueo |
| `ordenes` | monto, beneficiario, descripción y documento cifrados con AES; hash SHA-256 del documento; firmas SHA256withRSA del solicitante y del autorizador; estado |
| `tokens_revocados` | `jti` de tokens cerrados antes de expirar |
| `bitacora_seguridad` | eventos con cadena SHA-256 (`hash_anterior`, `hash_actual`) |

Reglas dentro de la base:

- `ck_ordenes_segregacion`: el autorizador nunca puede ser el solicitante.
- `ck_ordenes_decision`: una orden pendiente no tiene autorizador ni firma; una decidida tiene los tres datos.
- Nombres de usuario solo `a-z`, `0-9`, `.` y `_`, de 3 a 30 caracteres.

## Usuario de menor privilegio `securevault_app`

| Tabla | Permisos |
|---|---|
| `roles` | SELECT |
| `usuarios` | SELECT; UPDATE solo en contraseña, llave pública, TOTP, intentos y bloqueo |
| `ordenes` | SELECT, INSERT; UPDATE solo en `estado`, `autorizador_id`, `firma_autorizador`, `fecha_decision` |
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

Contraseñas solo para la demostración. La llave pública se registra desde el cliente la primera vez que el usuario entra, y el secreto TOTP de los autorizadores se genera desde el Core, porque ambos dependen de llaves que no se guardan en el repositorio.

## Comprobar permisos

```
mysql -h 127.0.0.1 -u securevault_app -p securevault -e "DELETE FROM bitacora_seguridad"
```

Debe responder `DELETE command denied`.

## IntelliJ (Database Explorer)

Con `skip_name_resolve` activo, `root` en `localhost:3306` falla con `Host '127.0.0.1' is not allowed`, porque `root@localhost` solo vale por socket. En el data source de IntelliJ:

- Para `root`: Connection type **Unix Socket**, socket `/tmp/mysql.sock` (Homebrew).
- Para `securevault_app`: Connection type **default**, Host `127.0.0.1`, Port `3306`, y en la pestaña SSH/SSL activar **Use SSL** con modo `REQUIRE`.
