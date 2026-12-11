package mx.uv.fei.securevault.core.security;


import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;

import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.user.SecondFactor;


public final class TestTotp {

    public static final String RFC_SECRET_TEXT = "12345678901234567890";

    private TestTotp() {
    }

    public static byte[] secret() {
        return RFC_SECRET_TEXT.getBytes(StandardCharsets.US_ASCII);
    }

    public static String codeAt(Instant instant) throws GeneralSecurityException {
        return new TotpVerifier().generate(secret(), TotpVerifier.stepAt(instant));
    }

    public static byte[] sealedSecretFor(Username username) throws GeneralSecurityException {
        return new FieldCipher(TestSecretKeys.dataKey()).encrypt(secret(), SecondFactor.secretLocationOf(username));
    }

    public static SecondFactor secondFactor() {
        return new SecondFactor(new FieldCipher(TestSecretKeys.dataKey()), new TotpVerifier());
    }
}
