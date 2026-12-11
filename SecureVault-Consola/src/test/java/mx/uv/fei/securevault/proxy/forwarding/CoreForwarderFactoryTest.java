package mx.uv.fei.securevault.proxy.forwarding;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;

import mx.uv.fei.securevault.proxy.config.ClientChannelConfig;
import mx.uv.fei.securevault.proxy.config.ProxyConfig;
import mx.uv.fei.securevault.proxy.listener.ListenerConfig;
import mx.uv.fei.securevault.proxy.security.Secret;
import mx.uv.fei.securevault.proxy.testing.TestKeystore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


class CoreForwarderFactoryTest {

    private static final String CORE_HOST = "127.0.0.1";
    private static final int CORE_PORT = 9443;
    private static final int TIMEOUT_MILLIS = 1000;
    private static final int MAX_BYTES = 1024;
    private static final ClientChannelConfig NO_CLIENT_CHANNEL = null;
    private static final ListenerConfig NO_LISTENER = null;

    @TempDir
    Path folder;

    @Test
    void create_ValidTrustStore_WipesTrustStorePassword()
            throws IOException, InterruptedException, GeneralSecurityException {
        Path keystore = TestKeystore.generate(folder, "core.p12");
        Path trustStore = TestKeystore.exportTrustStore(keystore, folder.resolve("trust.p12"));
        ProxyConfig config = config(trustStore);

        CoreForwarderFactory.create(config);

        assertArrayEquals(new char[TestKeystore.PASSWORD.length()], config.getTrustStorePassword().copyValue());
    }

    @Test
    void create_MissingTrustStore_WipesTrustStorePassword() {
        ProxyConfig config = config(folder.resolve("missing.p12"));

        createIgnoringFailure(config);

        assertArrayEquals(new char[TestKeystore.PASSWORD.length()], config.getTrustStorePassword().copyValue());
    }

    private void createIgnoringFailure(ProxyConfig config) {
        try {
            CoreForwarderFactory.create(config);
        } catch (IOException | GeneralSecurityException e) {
            folder.toFile().deleteOnExit();
        }
    }

    private ProxyConfig config(Path trustStore) {
        return new ProxyConfig(CORE_HOST, CORE_PORT, trustStore.toString(),
                new Secret(TestKeystore.PASSWORD.toCharArray()), TIMEOUT_MILLIS, TIMEOUT_MILLIS, MAX_BYTES, MAX_BYTES,
                TestCoreKeys.KEY_ID, TestCoreKeys.key(), NO_CLIENT_CHANNEL,
                NO_LISTENER);
    }
}
