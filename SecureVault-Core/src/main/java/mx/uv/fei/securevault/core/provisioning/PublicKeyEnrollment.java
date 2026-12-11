package mx.uv.fei.securevault.core.provisioning;


import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.Locale;

import mx.uv.fei.securevault.core.domain.Username;


public final class PublicKeyEnrollment {

    private static final String SQL_UPDATE_PUBLIC_KEY =
            "UPDATE usuarios SET llave_publica = FROM_BASE64('%s') WHERE usuario = '%s' AND llave_publica IS NULL;";
    private static final String SQL_CHECK_PUBLIC_KEY = "SELECT usuario, llave_publica = FROM_BASE64('%s') "
            + "AS llave_cargada FROM usuarios WHERE usuario = '%s';";

    private final Username username;
    private final RSAPublicKey publicKey;

    public PublicKeyEnrollment(Username username, RSAPublicKey publicKey) {
        this.username = username;
        this.publicKey = publicKey;
    }

    public Username getUsername() {
        return username;
    }

    public RSAPublicKey getPublicKey() {
        return publicKey;
    }

    public String toSqlStatement() {
        return statementFrom(SQL_UPDATE_PUBLIC_KEY);
    }

    public String toCheckStatement() {
        return statementFrom(SQL_CHECK_PUBLIC_KEY);
    }

    private String statementFrom(String template) {
        return String.format(Locale.ROOT, template, Base64.getEncoder().encodeToString(publicKey.getEncoded()),
                username.getValue());
    }
}
