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
