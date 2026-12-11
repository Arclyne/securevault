package mx.uv.fei.securevault.proxy.forwarding;


import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.Path;

import mx.uv.fei.securevault.proxy.security.Secret;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


class CoreSocketFactoryTest {

    @TempDir
    Path folder;

    @Test
    void createContext_MissingTrustStore_ThrowsFileNotFoundException() {
        Path missing = folder.resolve("missing.p12");
        Secret password = new Secret(TestKeystore.PASSWORD.toCharArray());

        assertThrows(FileNotFoundException.class, () -> CoreSocketFactory.createContext(missing, password));
    }

    @Test
    void createContext_WrongPassword_ThrowsIOException() throws IOException, InterruptedException {
        Path trustStore = TestKeystore.generate(folder, "core.p12");
        Secret wrongPassword = new Secret("wrong-password".toCharArray());

        assertThrows(IOException.class, () -> CoreSocketFactory.createContext(trustStore, wrongPassword));
    }
}
