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
