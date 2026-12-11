package mx.uv.fei.securevault.core;

import mx.uv.fei.securevault.core.config.Configuracion;
import mx.uv.fei.securevault.core.datos.ConexionBD;

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public final class Main {

    private static final String ARCHIVO_CONFIGURACION = "config.properties";

    private Main() {
    }

    public static void main(String[] args) {
        String ruta = args.length > 0 ? args[0] : ARCHIVO_CONFIGURACION;
        Configuracion configuracion;
        try {
            configuracion = Configuracion.cargar(ruta);
        } catch (IOException e) {
            System.err.println("Configuración inválida: " + e.getMessage());
            System.exit(1);
            return;
        }
        System.out.println("Configuración cargada. Puerto del servidor: " + configuracion.getPuertoServidor());
        ConexionBD conexionBD = new ConexionBD(configuracion);
        try {
            probarConexion(conexionBD);
        } catch (SQLException e) {
            System.err.println("No se pudo conectar a MySQL (SQLState " + e.getSQLState() + "): " + e.getMessage());
            System.exit(2);
        } finally {
            configuracion.limpiarSecretos();
        }
    }

    private static void probarConexion(ConexionBD conexionBD) throws SQLException {
        try (Connection conexion = conexionBD.abrir();
             PreparedStatement consultaRoles = conexion.prepareStatement("SELECT COUNT(*) FROM roles");
             PreparedStatement consultaTls = conexion.prepareStatement("SHOW SESSION STATUS LIKE 'Ssl_version'");
             ResultSet roles = consultaRoles.executeQuery();
             ResultSet tls = consultaTls.executeQuery()) {
            int totalRoles = roles.next() ? roles.getInt(1) : 0;
            String versionTls = tls.next() ? tls.getString(2) : "";
            if (versionTls == null || versionTls.isEmpty()) {
                throw new SQLException("La conexión no está cifrada con TLS", "08000");
            }
            System.out.println("Conexión a MySQL correcta. Roles en la base: " + totalRoles + ". Cifrado: " + versionTls);
        }
    }
}
