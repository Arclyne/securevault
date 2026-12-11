package mx.uv.fei.securevault.channel;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.GeneralSecurityException;

import javax.crypto.SecretKey;

import org.junit.jupiter.api.Test;


class ResponseSealerTest {

    private static final String ROLE = "OPERADOR";

    private final ResponseSealer sealer = new ResponseSealer(TestChannel.cipher());

    @Test
    void seal_Response_HidesRole() throws GeneralSecurityException {
        SecretKey key = TestChannel.cipher().newKey();

        String line = sealer.seal(TestChannel.RESPONSE, key);

        assertFalse(line.contains(ROLE));
    }

    @Test
    void seal_NullResponse_ThrowsIllegalArgumentException() throws GeneralSecurityException {
        SecretKey key = TestChannel.cipher().newKey();

        assertThrows(IllegalArgumentException.class, () -> sealer.seal(null, key));
    }
}
