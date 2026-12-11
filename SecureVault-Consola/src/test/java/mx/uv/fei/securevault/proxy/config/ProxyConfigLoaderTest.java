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
    private static final String KEYSTORE_PASSWORD = "keystore-password";
    private static final String KEYSTORE_FILE = "proxy.p12";
    private static final String KEY_ALIAS = "securevault-proxy";
    private static final int CLOCK_SKEW_SECONDS = 60;
    private static final int NONCE_CAPACITY = 500;
    private static final String LISTEN_HOST = "192.168.1.30";
    private static final String LISTEN_PORT = "9500";
    private static final int REQUESTS_PER_SECOND = 7;
    private static final String NOT_A_NUMBER = "many";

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
        properties.setProperty(ProxyConfigLoader.PROXY_KEYSTORE_KEY, KEYSTORE_FILE);
        properties.setProperty(ProxyConfigLoader.PROXY_KEY_ALIAS_KEY, KEY_ALIAS);
        properties.setProperty(ProxyConfigLoader.LISTEN_HOST_KEY, LISTEN_HOST);
        properties.setProperty(ProxyConfigLoader.LISTEN_PORT_KEY, LISTEN_PORT);
        environment = new HashMap<>();
        environment.put(ProxyConfigLoader.PROXY_KEY_VARIABLE, ENCODED_KEY);
        environment.put(ProxyConfigLoader.TRUST_STORE_PASSWORD_VARIABLE, TRUST_STORE_PASSWORD);
        environment.put(ProxyConfigLoader.KEYSTORE_PASSWORD_VARIABLE, KEYSTORE_PASSWORD);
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

    @Test
    void load_ValidFile_ReadsKeystorePath() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(KEYSTORE_FILE, config.getClientChannel().getKeystorePath());
    }

    @Test
    void load_ValidFile_ReadsKeyAlias() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(KEY_ALIAS, config.getClientChannel().getKeyAlias());
    }

    @Test
    void load_ValidFile_ReadsKeystorePassword() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertArrayEquals(KEYSTORE_PASSWORD.toCharArray(), config.getClientChannel().getKeystorePassword().copyValue());
    }

    @Test
    void load_NoClockSkew_UsesDefault() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(ProxyConfigLoader.DEFAULT_MAX_CLOCK_SKEW_SECONDS,
                config.getClientChannel().getMaxClockSkewSeconds());
    }

    @Test
    void load_ClockSkewSet_ReadsValue() throws IOException, ConfigException {
        properties.setProperty(ProxyConfigLoader.CLIENT_MAX_CLOCK_SKEW_KEY, String.valueOf(CLOCK_SKEW_SECONDS));

        ProxyConfig config = load();

        assertEquals(CLOCK_SKEW_SECONDS, config.getClientChannel().getMaxClockSkewSeconds());
    }

    @Test
    void load_NoNonceCapacity_UsesDefault() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(ProxyConfigLoader.DEFAULT_NONCE_CAPACITY, config.getClientChannel().getNonceCapacity());
    }

    @Test
    void load_ClockSkewAboveMaximum_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CLIENT_MAX_CLOCK_SKEW_KEY,
                String.valueOf(ProxyConfigLoader.MAXIMUM_MAX_CLOCK_SKEW_SECONDS + 1));

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_NonceCapacityZero_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CLIENT_NONCE_CAPACITY_KEY, "0");

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_NonceCapacitySet_ReadsValue() throws IOException, ConfigException {
        properties.setProperty(ProxyConfigLoader.CLIENT_NONCE_CAPACITY_KEY, String.valueOf(NONCE_CAPACITY));

        ProxyConfig config = load();

        assertEquals(NONCE_CAPACITY, config.getClientChannel().getNonceCapacity());
    }

    @Test
    void load_ClockSkewZero_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CLIENT_MAX_CLOCK_SKEW_KEY, "0");

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_NonceCapacityAboveMaximum_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CLIENT_NONCE_CAPACITY_KEY,
                String.valueOf(ProxyConfigLoader.MAXIMUM_NONCE_CAPACITY + 1));

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_NonceCapacityNotNumber_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CLIENT_NONCE_CAPACITY_KEY, NOT_A_NUMBER);

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_MissingKeystore_ThrowsConfigException() {
        properties.remove(ProxyConfigLoader.PROXY_KEYSTORE_KEY);

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_MissingKeyAlias_ThrowsConfigException() {
        properties.remove(ProxyConfigLoader.PROXY_KEY_ALIAS_KEY);

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_MissingKeystorePassword_ThrowsConfigException() {
        environment.remove(ProxyConfigLoader.KEYSTORE_PASSWORD_VARIABLE);

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_ValidFile_ReadsListenHost() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(LISTEN_HOST, config.getListener().getListenHost());
    }

    @Test
    void load_ValidFile_ReadsListenPort() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(Integer.parseInt(LISTEN_PORT), config.getListener().getListenPort());
    }

    @Test
    void load_MissingListenHost_ThrowsConfigException() {
        properties.remove(ProxyConfigLoader.LISTEN_HOST_KEY);

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_MissingListenPort_ThrowsConfigException() {
        properties.remove(ProxyConfigLoader.LISTEN_PORT_KEY);

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_NoLineLimit_UsesDefault() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(ProxyConfigLoader.DEFAULT_MAX_LINE_BYTES, config.getListener().getMaxLineBytes());
    }

    @Test
    void load_LineLimitBelowMinimum_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CLIENT_MAX_LINE_BYTES_KEY,
                String.valueOf(ProxyConfigLoader.MINIMUM_MAX_LINE_BYTES - 1));

        assertThrows(ConfigException.class, this::load);
    }

    @Test
    void load_RequestsPerSecondSet_ReadsValue() throws IOException, ConfigException {
        properties.setProperty(ProxyConfigLoader.CLIENT_REQUESTS_PER_SECOND_KEY, String.valueOf(REQUESTS_PER_SECOND));

        ProxyConfig config = load();

        assertEquals(REQUESTS_PER_SECOND, config.getListener().getRequestsPerSecond());
    }

    @Test
    void load_NoClientTimeout_UsesDefaultMillis() throws IOException, ConfigException {
        ProxyConfig config = load();

        assertEquals(TimeUnit.SECONDS.toMillis(ProxyConfigLoader.DEFAULT_CLIENT_REQUEST_TIMEOUT_SECONDS),
                config.getListener().getRequestTimeoutMillis());
    }

    @Test
    void load_ConnectionsPerIpZero_ThrowsConfigException() {
        properties.setProperty(ProxyConfigLoader.CLIENT_MAX_CONNECTIONS_PER_IP_KEY, "0");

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
