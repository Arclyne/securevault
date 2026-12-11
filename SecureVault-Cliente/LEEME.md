# SecureVault-Cliente

Cliente JavaFX. Toda petición va cifrada al proxy (`SecureVault-Consola`) con el canal híbrido del paquete `channel`, igual al del proxy.

## Configuración
Al arrancar, el cliente lee `client.properties` de la carpeta de trabajo (en IntelliJ, la del módulo). Otra ruta se puede pasar con `-Dsecurevault.client.config=/ruta/client.properties`.

| Clave | Valor |
|---|---|
| `proxy.host` | IP del proxy (`127.0.0.1` si corre en la misma computadora) |
| `proxy.port` | `listen.port` del proxy (9500) |
| `proxy.certificate` | Ruta de `proxy.cer`; si es relativa, se toma junto a `client.properties` |

`proxy.cer` se copia de la computadora del proxy y no se sube al repo. Debe ser RSA de 2048 bits.

## Inicio de sesión
La pantalla de login solo valida el formato. El usuario, la contraseña y el código TOTP del teclado virtual viajan juntos en un solo `LOGIN` al confirmar el código. Si el Core lo rechaza, hay que volver a escribir la contraseña: el cliente la borra de memoria después de enviarla.
