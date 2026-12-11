package mx.uv.fei.securevault.core.provisioning;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.interfaces.RSAPublicKey;
import java.util.Base64;

import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.TestRsaKeys;
import org.junit.jupiter.api.Test;


public class PublicKeyEnrollmentTest {

    private static final String USER = "operador1";
    private static final String UPDATE_START = "UPDATE usuarios SET llave_publica = FROM_BASE64('";
    private static final String UPDATE_END = "') WHERE usuario = '" + USER + "' AND llave_publica IS NULL;";
    private static final String CHECK_START = "SELECT usuario, llave_publica = FROM_BASE64('";
    private static final String CHECK_END = "') AS llave_cargada FROM usuarios WHERE usuario = '" + USER + "';";

    @Test
    public void toSqlStatement_RsaKey_FillsOnlyAnEmptyKey() throws Exception {
        RSAPublicKey key = (RSAPublicKey) TestRsaKeys.requester().getPublic();
        String expected = UPDATE_START + Base64.getEncoder().encodeToString(key.getEncoded()) + UPDATE_END;

        assertEquals(expected, new PublicKeyEnrollment(Username.of(USER), key).toSqlStatement());
    }

    @Test
    public void toCheckStatement_RsaKey_ComparesStoredKey() throws Exception {
        RSAPublicKey key = (RSAPublicKey) TestRsaKeys.requester().getPublic();
        String expected = CHECK_START + Base64.getEncoder().encodeToString(key.getEncoded()) + CHECK_END;

        assertEquals(expected, new PublicKeyEnrollment(Username.of(USER), key).toCheckStatement());
    }
}
