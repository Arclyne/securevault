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

## Probar con el Core y el proxy

Antes: el Core y el proxy corriendo y la prueba `PING` funcionando (ver `SecureVault-Consola/LEEME.md`). Desde que arranca el proxy hay que esperar 2 minutos.

### 1. Códigos TOTP (una vez, en la computadora del servidor)
Con `SV_DATA_KEY` definida, seguir `sql/LEEME.md`, sección "Secretos TOTP". Cada línea de `totp-secretos.txt` trae el secreto de un usuario: se da de alta en una app autenticadora (Google Authenticator, Microsoft Authenticator o Aegis), con "ingresar clave manualmente", tipo "basada en tiempo". La hora del celular y la del servidor deben coincidir.

### 2. Llave de cada operador y autorizador (en la computadora del cliente)
El cliente busca la llave en `~/.securevault/<usuario>.p12`, con el alias igual al usuario. Por ejemplo, para `operador1` (keytool pide la contraseña, que después se escribe al firmar):
```
mkdir -p ~/.securevault
keytool -genkeypair -alias operador1 -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname "CN=operador1, OU=SecureVault" -validity 365 -storetype PKCS12 -keystore ~/.securevault/operador1.p12
keytool -exportcert -alias operador1 -storetype PKCS12 -keystore ~/.securevault/operador1.p12 -file operador1.cer
```
El `.cer` solo trae la llave pública. Se copia a la computadora del servidor y se carga como dice `sql/LEEME.md`, sección "Llaves públicas".

### 3. Certificado del proxy
Copiar el `proxy.cer` de la computadora del proxy a `SecureVault-Cliente/`, junto a `client.properties`. En dos computadoras, cambiar `proxy.host` por la IP del proxy.

### 4. Ejecutar
En IntelliJ, ejecutar `mx.uv.fei.securevault.client.ClientApplication` con la carpeta de trabajo en `SecureVault-Cliente` y un JDK que traiga JavaFX.

1. Entrar como `operador1`, con su contraseña y el código de la app.
2. Llenar monto, beneficiario y descripción, elegir un PDF, PNG o JPG y presionar "Firmar y enviar orden".
3. Escribir la contraseña de la llave. Si el Core la acepta, aparece "Orden enviada. Folio: …" y la orden se agrega a la tabla.

| Mensaje | Qué revisar |
|---|---|
| No se pudo preparar la conexión con el proxy | Falta `proxy.cer` junto a `client.properties`, o no es RSA de 2048 |
| No se pudo comunicar con el servidor | El proxy no corre, `proxy.host`/`proxy.port` no coinciden, o faltaron los 2 minutos |
| Usuario, contraseña o código incorrectos | Contraseña o código; el código no se puede repetir dentro de los mismos 30 s |
| No se pudo abrir tu llave | Contraseña del `.p12` o falta `~/.securevault/<usuario>.p12` |
| La firma no coincide con la llave registrada | El `.cer` cargado en la base no es del `.p12` que se usó |
| El servidor no pudo guardar la orden | El usuario no tiene llave pública cargada |
