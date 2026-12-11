package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.sql.SQLException;


interface ConnectionSource {

    Connection open() throws SQLException;
}
