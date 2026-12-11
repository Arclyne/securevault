# Base de datos SecureVault

Se instala en la computadora del servidor (Core + MySQL). Requiere MySQL 8.0.18 o superior.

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

El script borra y vuelve a crear la base `securevault` y el usuario `securevault_app`. Al terminar imprime una tabla con la contraseña generada para `securevault_app` (columna `generated password`). Solo se muestra una vez: guardarla en la variable de entorno `SV_DB_PASSWORD` de la computadora del servidor. Si se pierde, volver a cargar el script.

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
mysql -u securevault_app -p securevault -e "DELETE FROM bitacora_seguridad"
```

Debe responder `DELETE command denied`.
