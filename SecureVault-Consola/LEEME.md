# SecureVault-Consola (proxy inverso)

Recibe las órdenes del cliente cifradas con el canal híbrido (RSA-OAEP + AES-GCM, E-10), revisa frescura y repetición, y las reenvía al Core por TLS con un sobre firmado con HMAC-SHA256 (E-19, E-20). La respuesta del Core vuelve al cliente cifrada con la misma llave del mensaje.

## Requisitos de cada computadora
- `java -version` debe decir 1.8.0_161 o más nuevo en las tres PC (AES-256 sin restricciones; TLS 1.3 desde 8u261). El proxy no arranca si la JVM no permite AES-256.
- Relojes sincronizados con NTP en cliente, proxy y Core: el proxy acepta ±120 s (`client.max.clock.skew.seconds`) y el Core ±30 s.

## Llaves (nunca se suben al repo ni se pegan en el chat)
Usa el `keytool` del mismo JDK 8 que corre el proxy (`$JAVA_HOME/bin/keytool`; en Windows `"%JAVA_HOME%\bin\keytool.exe"` si no está en el PATH). Un `.p12` creado con el `keytool` de Java 17 o más nuevo puede no abrir en Java 8 anterior a 8u301. La contraseña que te pide `keytool` es la que después va en la variable de entorno.

1. Llave del proxy, en la PC del proxy:
   ```
   keytool -genkeypair -alias securevault-proxy -keyalg RSA -keysize 2048 -validity 365 -storetype PKCS12 -keystore proxy.p12 -dname "CN=SecureVault-Proxy"
   keytool -exportcert -rfc -alias securevault-proxy -keystore proxy.p12 -file proxy.cer
   ```
   `proxy.cer` (solo la llave pública) se copia al cliente. Debe ser RSA de 2048 bits exactos.
2. Confianza en el Core, con el `core.p12` del Core (`keytool -list -keystore core.p12` muestra su alias):
   ```
   keytool -exportcert -rfc -alias <alias-del-core> -keystore core.p12 -file core.cer
   keytool -importcert -noprompt -alias securevault-core -file core.cer -storetype PKCS12 -keystore core-trust.p12
   ```
   `core-trust.p12` va junto al proxy y debe tener un solo certificado y ninguna llave privada.

## Variables de entorno
| Variable | Valor |
|---|---|
| `SV_PROXY_PSK` | La misma llave Base64 (32 bytes o más) que usa el Core |
| `SV_PROXY_TRUSTSTORE_PASSWORD` | Contraseña de `core-trust.p12` |
| `SV_PROXY_KEYSTORE_PASSWORD` | Contraseña de `proxy.p12` |

Ejemplo (los valores reales no se escriben en archivos del repo):
- macOS/Linux: `export SV_PROXY_KEYSTORE_PASSWORD='…'`
- Windows (cmd): `set SV_PROXY_KEYSTORE_PASSWORD=…`
- Windows (PowerShell): `$env:SV_PROXY_KEYSTORE_PASSWORD = '…'`
- IntelliJ: Run/Debug Configurations → Environment variables.

## Configuración (`config.properties`)
- `listen.host` / `listen.port`: IP de la red local del proxy y su puerto (obligatorios; `127.0.0.1` solo para pruebas en una sola PC).
- `core.host` / `core.port`: dónde escucha el Core.
- `proxy.keystore`, `proxy.key.alias`, `core.truststore`: rutas y alias de los archivos de arriba.
- Límites: `client.requests.per.second` y `client.request.burst` (5 por IP, E-17), `client.max.connections.per.ip` (4), `client.max.line.bytes` (4 MiB, E-18; cabe un documento de 2 MiB), `client.max.large.requests` (2), `client.request.timeout.seconds` (30).

## Ejecutar y probar
```
mvn test
mvn compile dependency:copy-dependencies -DincludeScope=runtime
java -cp "target/classes:target/dependency/*" mx.uv.fei.securevault.proxy.Main config.properties
```
En Windows el separador del `-cp` es `;`. Desde IntelliJ: ejecutar `mx.uv.fei.securevault.proxy.Main` con las tres variables de entorno.

Tras arrancar, el proxy rechaza durante ~120 s los mensajes que pudieron enviarse antes del reinicio (protección contra repetición).

## Prueba proxy ↔ Core (PING)
`LiveProxyPingTest` cifra un `PING` como lo haría el cliente, lo manda al proxy que está corriendo y espera `PONG` del Core. Sin sus tres variables se salta, así que `mvn test` normal no lo corre.

1. Arrancar el Core (ver `README.md` de la raíz) y después el proxy. Los dos deben mostrar en el log que escuchan (`TLS server listening on …` y `Listening for clients on …`).
2. Esperar 2 minutos desde que arrancó el proxy: antes de eso rechaza todo con `SENT_BEFORE_RESTART`.
3. En otra terminal, en `SecureVault-Consola`:
   ```
   export SV_LIVE_PROXY_HOST=127.0.0.1
   export SV_LIVE_PROXY_PORT=9500
   export SV_LIVE_PROXY_CERT=/ruta/a/proxy.cer
   mvn test -Dtest=LiveProxyPingTest
   ```
   En IntelliJ: ejecutar `LiveProxyPingTest` con esas tres variables de entorno.
4. Funcionó si el log dice `Core answered through the proxy: {"status":"OK","data":{"message":"PONG"}}` y el test pasa.

| Respuesta | Qué revisar |
|---|---|
| `code 400` y en el proxy `SENT_BEFORE_RESTART` | Faltó esperar los 2 minutos |
| `code 400` y en el Core `Invalid HMAC signature` | `SV_PROXY_PSK` distinta en el Core y en el proxy |
| `code 500` | El Core no está corriendo, `core.host`/`core.port` no coinciden o `core-trust.p12` no es del `core.p12` actual |
| `Connection refused` | El proxy no está corriendo o el host/puerto del test no coincide con `listen.host`/`listen.port` |

En dos computadoras: el Core usa `server.host` con su IP de red local; el proxy pone esa IP en `core.host` y su propia IP en `listen.host`; el test usa la IP del proxy en `SV_LIVE_PROXY_HOST`.

## Contrato con el cliente
Cada petición es una línea `{key, iv, data}` y cada respuesta una línea `{iv, data}` cifrada con la misma llave del mensaje. Si el proxy no puede abrir la trama, contesta en texto plano `{"status":"ERROR","code":N,"traceId":"…"}` y cierra la conexión; el cliente debe tratarlo como fallo de red y no como veredicto del servidor.

| Caso | Código | Cómo viaja | Conexión |
|---|---|---|---|
| Trama que no se puede abrir | 400 | texto plano | se cierra |
| Línea demasiado larga | 300 | texto plano | se cierra |
| Límite por IP o proxy saturado | 500 | texto plano | se cierra |
| Reloj desfasado, mensaje repetido o anterior al reinicio | 400 | cifrado | sigue abierta |
| Sobre demasiado grande para el Core | 300 | cifrado | sigue abierta |
| Core caído o caché de nonces lleno | 500 | cifrado | sigue abierta |
