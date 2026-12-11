package mx.uv.fei.securevault.core.datos;

import mx.uv.fei.securevault.core.config.Configuracion;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Properties;

public final class ConexionBD {

    private final Configuracion configuracion;

    public ConexionBD(Configuracion configuracion) {
        this.configuracion = configuracion;
    }

    public Connection abrir() throws SQLException {
        Properties propiedades = new Properties();
        propiedades.setProperty("user", configuracion.getUsuarioBaseDatos());
        char[] password = configuracion.copiarPasswordBaseDatos();
        try {
            propiedades.setProperty("password", new String(password));
            return DriverManager.getConnection(configuracion.getUrlBaseDatos(), propiedades);
        } finally {
            Arrays.fill(password, '\0');
            propiedades.clear();
        }
    }
}
