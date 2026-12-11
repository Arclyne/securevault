package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import mx.uv.fei.securevault.core.protocol.TestProxySigner;
import org.junit.jupiter.api.Test;


public class MessageAuthenticatorTest {

    private static final String CONTENT = "proxy-01\n1765420000\nnonce\n{}";
    private static final String OTHER_CONTENT = "proxy-01\n1765420000\nnonce\n{ }";

    private final MessageAuthenticator authenticator = new MessageAuthenticator(TestProxySigner.key());

    @Test
    public void matches_OwnSignature_ReturnsTrue() throws Exception {
        byte[] signature = authenticator.sign(CONTENT);

        boolean matches = authenticator.matches(CONTENT, signature);

        assertTrue(matches);
    }

    @Test
    public void matches_SignatureOfOtherContent_ReturnsFalse() throws Exception {
        byte[] signature = authenticator.sign(OTHER_CONTENT);

        boolean matches = authenticator.matches(CONTENT, signature);

        assertFalse(matches);
    }
}
