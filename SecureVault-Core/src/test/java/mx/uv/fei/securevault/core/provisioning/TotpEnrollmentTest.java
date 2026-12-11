package mx.uv.fei.securevault.core.provisioning;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;

import mx.uv.fei.securevault.core.domain.Username;
import org.junit.jupiter.api.Test;


public class TotpEnrollmentTest {

    private static final Username USERNAME = Username.of("autorizador1");
    private static final byte[] SEALED_SECRET = "sealed".getBytes(StandardCharsets.US_ASCII);
    private static final String BASE32_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    private static final String EXPECTED_SQL = "UPDATE usuarios SET totp_secreto_cifrado = FROM_BASE64('c2VhbGVk'), "
            + "totp_ultimo_paso = NULL WHERE usuario = 'autorizador1';";
    private static final String EXPECTED_AUTHENTICATOR_LINE = "autorizador1 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ "
            + "otpauth://totp/SecureVault:autorizador1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
            + "&issuer=SecureVault&algorithm=SHA1&digits=6&period=30";

    private final TotpEnrollment enrollment = new TotpEnrollment(USERNAME, SEALED_SECRET, BASE32_SECRET);

    @Test
    public void toSqlStatement_Enrollment_UpdatesSecretOfThatUser() {
        assertEquals(EXPECTED_SQL, enrollment.toSqlStatement());
    }

    @Test
    public void toAuthenticatorLine_Enrollment_ListsSecretAndUri() {
        assertEquals(EXPECTED_AUTHENTICATOR_LINE, enrollment.toAuthenticatorLine());
    }
}
