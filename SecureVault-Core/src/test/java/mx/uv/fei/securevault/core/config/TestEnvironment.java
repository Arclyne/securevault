package mx.uv.fei.securevault.core.config;


import java.util.HashMap;
import java.util.Map;

import mx.uv.fei.securevault.core.protocol.TestProxySigner;
import mx.uv.fei.securevault.core.security.TestSecretKeys;


public final class TestEnvironment {

    public static final String UNUSED_KEYSTORE_PASSWORD = "not-used-in-database-tests";
    private static final Map<String, String> TEST_DEFAULTS = createTestDefaults();

    private TestEnvironment() {
    }

    public static String readWithTestDefaults(String variable) {
        String value = System.getenv(variable);
        if (value == null) {
            value = TEST_DEFAULTS.get(variable);
        }

        return value;
    }

    private static Map<String, String> createTestDefaults() {
        Map<String, String> defaults = new HashMap<>();
        defaults.put(AppConfigLoader.KEYSTORE_PASSWORD_VARIABLE, UNUSED_KEYSTORE_PASSWORD);
        defaults.put(AppConfigLoader.PROXY_KEY_VARIABLE, TestProxySigner.ENCODED_KEY);
        defaults.put(AppConfigLoader.SECURITY_LOG_KEY_VARIABLE, TestSecretKeys.ENCODED_LOG_KEY);
        defaults.put(AppConfigLoader.DATA_KEY_VARIABLE, TestSecretKeys.ENCODED_DATA_KEY);
        defaults.put(AppConfigLoader.TOKEN_KEY_VARIABLE, TestSecretKeys.ENCODED_TOKEN_KEY);

        return defaults;
    }
}
