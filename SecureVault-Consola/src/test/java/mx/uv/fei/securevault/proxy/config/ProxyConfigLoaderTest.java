package mx.uv.fei.securevault.proxy.config;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


class ProxyConfigLoaderTest {

    private static final String KEY_TEXT = "securevault-proxy-test-key-32-bytes!";
    private static final String ENCODED_KEY =
            Base64.getEncoder().encodeToString(KEY_TEXT.getBytes(StandardCharsets.UTF_8));
    private static final String SHORT_KEY = Base64.getEncoder().encodeToString(new byte[16]);
    private static final String CORE_HOST = "192.168.1.20";
    private static final String CORE_PORT = "9443";
    private static final String FILE_NAME = "config.properties";
    private static final int RESPONSE_TIMEOUT_SECONDS = 12;
    private static final String TRUST_STORE_PASSWORD = "trust-password";

    @TempDir
    Path folder;

    private Properties properties;
    private Map<String, String> environment;

    @BeforeEach
    void setUp() {
        properties = new Properties();
        properties.setProperty(ProxyConfigLoader.CORE_HOST_KEY, CORE_HOST);
        properties.setProperty(ProxyConfigLoader.CORE_PORT_KEY, CORE_PORT);
        properties.setProperty(ProxyConfigLoader.CORE_TRUST_STORE_KEY, "core-trust.p12");
        properties.setProperty(ProxyConfigLoader.ACCESS_KEY_ID_KEY, "proxy-01");
        environment = new HashMap<>();
        environment.put(ProxyConfigLoader.PROXY_KEY_VARIABLE, ENCODED_KEY);
        environment.put(ProxyConfigLoader.TRUST_STORE_PASSWORD_VARIABLE, TRUST_STORE_PASSWORD);
    }

    @Test
    void load_ValidFile_ReadsCoreHost() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(CORE_HOST, config.getCoreHost());
    }

    @Test
    void load_ValidFile_ReadsCorePort() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(Integer.parseInt(CORE_PORT), config.getCorePort());
    }

    @Test
    void load_ValidKey_KeepsKeyBytes() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertArrayEquals(KEY_TEXT.getBytes(StandardCharsets.UTF_8), config.getProxyKey().getEncoded());
    }

    @Test
    void load_ValidFile_ReadsTrustStorePassword() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertArrayEquals(TRUST_STORE_PASSWORD.toCharArray(), config.getTrustStorePassword().copyValue());
    }

    @Test
    void load_NoEnvelopeLimit_UsesDefault() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(ProxyConfigLoader.DEFAULT_MAX_FRAME_BYTES, config.getMaxEnvelopeBytes());
    }

    @Test
    void load_NoConnectTimeout_UsesDefaultMillis() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(TimeUnit.SECONDS.toMillis(ProxyConfigLoader.DEFAULT_CONNECT_TIMEOUT_SECONDS),
                config.getConnectTimeoutMillis());
    }

    @Test
    void load_ResponseTimeoutSet_ConvertsToMillis() throws IOException, ConfigException {
        properties.setProperty(ProxyConfigLoader.CORE_RESPONSE_TIMEOUT_KEY, String.valueOf(RESPONSE_TIMEOUT_SECONDS));

        ProxyConfig config = load();

        assertEquals(TimeUnit.SECONDS.toMillis(RESPONSE_TIMEOUT_SECONDS), config.getResponseTimeoutMillis());
    }

    @Test
    void load_MissingFile_ThrowsConfigException() {
        Path missing = folder.resolve("missing.properties");

        assertThrows(ConfigException.class, () -> ProxyConfigLoader.load(missing.toString(), environment::get));
    }

    @Test
    void load_MissingCoreHost_ThrowsConfigException() {
        properties.remove(ProxyConfigLoader.CORE_HOST_KEY);

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_PortOutOfRange_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CORE_PORT_KEY, "70000");

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_PortNotNumber_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CORE_PORT_KEY, "core");

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_EnvelopeLimitAboveMaximum_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CORE_MAX_ENVELOPE_BYTES_KEY,
                String.valueOf(ProxyConfigLoader.MAXIMUM_MAX_FRAME_BYTES + 1));

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_ResponseLimitZero_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CORE_MAX_RESPONSE_BYTES_KEY, "0");

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_TimeoutAboveMaximum_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CORE_CONNECT_TIMEOUT_KEY,
                String.valueOf(ProxyConfigLoader.MAXIMUM_TIMEOUT_SECONDS + 1));

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_InvalidAccessKeyId_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.ACCESS_KEY_ID_KEY, "proxy 01");

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_MissingProxyKey_ThrowsConfigException() {
        environment.remove(ProxyConfigLoader.PROXY_KEY_VARIABLE);

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_ShortProxyKey_ThrowsConfigException() {
        environment.put(ProxyConfigLoader.PROXY_KEY_VARIABLE, SHORT_KEY);

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_ProxyKeyNotBase64_ThrowsConfigException() {
        environment.put(ProxyConfigLoader.PROXY_KEY_VARIABLE, "not*base64");

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_MissingTrustStorePassword_ThrowsConfigException() {
        environment.remove(ProxyConfigLoader.TRUST_STORE_PASSWORD_VARIABLE);

        assertThrows(ConfigException.class, this::load);
    }

    private ProxyConfig load() throws IOException, ConfigException {
        Path file = folder.resolve(FILE_NAME);
        try (OutputStream output = Files.newOutputStream(file)) {
            properties.store(output, null);
        }

        return ProxyConfigLoader.load(file.toString(), environment::get);
    }
}
