package mx.uv.fei.securevault.client.network;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;


public final class ProxySettingsLoader {

    public static final String HOST_KEY = "proxy.host";
    public static final String PORT_KEY = "proxy.port";
    public static final String CERTIFICATE_KEY = "proxy.certificate";
    private static final int MIN_PORT = 1;
    private static final int MAX_PORT = 65535;
    private static final String MISSING_KEY_MESSAGE = "Falta %s en %s";
    private static final String INVALID_PORT_MESSAGE = "El puerto del proxy no es válido";

    private ProxySettingsLoader() {
    }

    public static ProxySettings load(Path file) throws IOException {
        Properties properties = new Properties();
        try (InputStream input = Files.newInputStream(file)) {
            properties.load(input);
        }
        String host = required(properties, HOST_KEY, file);
        int port = portOf(required(properties, PORT_KEY, file));
        Path certificate = resolve(file, required(properties, CERTIFICATE_KEY, file));

        return new ProxySettings(host, port, certificate);
    }

    private static String required(Properties properties, String key, Path file) throws IOException {
        String value = properties.getProperty(key);
        if (value == null || value.trim().isEmpty()) {
            throw new IOException(String.format(MISSING_KEY_MESSAGE, key, file));
        }

        return value.trim();
    }

    private static int portOf(String value) throws IOException {
        int port;
        try {
            port = Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IOException(INVALID_PORT_MESSAGE, e);
        }
        if (port < MIN_PORT || port > MAX_PORT) {
            throw new IOException(INVALID_PORT_MESSAGE);
        }

        return port;
    }

    private static Path resolve(Path file, String certificate) {
        Path path = Paths.get(certificate);
        Path folder = file.toAbsolutePath().getParent();

        return path.isAbsolute() || folder == null ? path : folder.resolve(path);
    }
}
