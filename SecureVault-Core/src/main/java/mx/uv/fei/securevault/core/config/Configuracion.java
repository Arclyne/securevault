package mx.uv.fei.securevault.core.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Properties;

public final class Configuracion {

    private static final String VARIABLE_PASSWORD_BD = "SV_DB_PASSWORD";

    private final int puertoServidor;
    private final String urlBaseDatos;
    private final String usuarioBaseDatos;
    private final char[] passwordBaseDatos;

    private Configuracion(int puertoServidor, String urlBaseDatos, String usuarioBaseDatos, char[] passwordBaseDatos) {
        this.puertoServidor = puertoServidor;
        this.urlBaseDatos = urlBaseDatos;
        this.usuarioBaseDatos = usuarioBaseDatos;
        this.passwordBaseDatos = passwordBaseDatos;
    }

    public static Configuracion cargar(String rutaArchivo) throws IOException {
        Path ruta = Paths.get(rutaArchivo);
        if (!Files.isRegularFile(ruta)) {
            throw new IOException("No existe el archivo de configuración: " + ruta.toAbsolutePath());
        }
        Properties propiedades = new Properties();
        try (InputStream entrada = Files.newInputStream(ruta)) {
            propiedades.load(entrada);
        }
        int puerto = leerPuerto(propiedades, "servidor.puerto");
        String url = leerObligatoria(propiedades, "db.url");
        if (!url.startsWith("jdbc:mysql://")) {
            throw new IOException("db.url debe ser una URL jdbc:mysql://");
        }
        String usuario = leerObligatoria(propiedades, "db.usuario");
        char[] password = leerSecretoDeEntorno(VARIABLE_PASSWORD_BD);
        return new Configuracion(puerto, url, usuario, password);
    }

    private static String leerObligatoria(Properties propiedades, String clave) throws IOException {
        String valor = propiedades.getProperty(clave);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IOException("Falta la propiedad " + clave);
        }
        return valor.trim();
    }

    private static int leerPuerto(Properties propiedades, String clave) throws IOException {
        String valor = leerObligatoria(propiedades, clave);
        try {
            int puerto = Integer.parseInt(valor);
            if (puerto < 1 || puerto > 65535) {
                throw new IOException(clave + " fuera de rango: " + puerto);
            }
            return puerto;
        } catch (NumberFormatException e) {
            throw new IOException(clave + " no es un número");
        }
    }

    private static char[] leerSecretoDeEntorno(String variable) throws IOException {
        String valor = System.getenv(variable);
        if (valor == null || valor.isEmpty()) {
            throw new IOException("Falta la variable de entorno " + variable);
        }
        return valor.toCharArray();
    }

    public int getPuertoServidor() {
        return puertoServidor;
    }

    public String getUrlBaseDatos() {
        return urlBaseDatos;
    }

    public String getUsuarioBaseDatos() {
        return usuarioBaseDatos;
    }

    public char[] copiarPasswordBaseDatos() {
        return Arrays.copyOf(passwordBaseDatos, passwordBaseDatos.length);
    }

    public void limpiarSecretos() {
        Arrays.fill(passwordBaseDatos, '\0');
    }
}
