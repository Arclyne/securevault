package mx.uv.fei.securevault.client.network;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


class ProxySettingsLoaderTest {

    private static final String FILE_NAME = "client.properties";
    private static final String VALID = "proxy.host=192.168.1.30\nproxy.port=9500\nproxy.certificate=proxy.cer\n";
    private static final String NO_HOST = "proxy.port=9500\nproxy.certificate=proxy.cer\n";
    private static final String BAD_PORT = "proxy.host=192.168.1.30\nproxy.port=70000\nproxy.certificate=proxy.cer\n";
    private static final String HOST = "192.168.1.30";
    private static final int PORT = 9500;
    private static final String CERTIFICATE = "proxy.cer";

    @TempDir
    Path folder;

    @Test
    void load_ValidFile_ReadsHost() throws IOException {
        Path file = write(VALID);

        String host = ProxySettingsLoader.load(file).getHost();

        assertEquals(HOST, host);
    }

    @Test
    void load_ValidFile_ReadsPort() throws IOException {
        Path file = write(VALID);

        int port = ProxySettingsLoader.load(file).getPort();

        assertEquals(PORT, port);
    }

    @Test
    void load_RelativeCertificate_ResolvesNextToFile() throws IOException {
        Path file = write(VALID);

        Path certificate = ProxySettingsLoader.load(file).getCertificate();

        assertEquals(folder.resolve(CERTIFICATE).toAbsolutePath(), certificate);
    }

    @Test
    void load_MissingHost_ThrowsIOException() throws IOException {
        Path file = write(NO_HOST);

        assertThrows(IOException.class, () -> ProxySettingsLoader.load(file));
    }

    @Test
    void load_PortOutOfRange_ThrowsIOException() throws IOException {
        Path file = write(BAD_PORT);

        assertThrows(IOException.class, () -> ProxySettingsLoader.load(file));
    }

    private Path write(String content) throws IOException {
        return Files.write(folder.resolve(FILE_NAME), content.getBytes(StandardCharsets.ISO_8859_1));
    }
}
