package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Base64;

import mx.uv.fei.securevault.core.domain.AccessKeyId;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import org.junit.jupiter.api.Test;


public class ProxyAuthenticatorTest {

    private static final String OTHER_KEY_ID = "proxy-99";
    private static final String ALTERED_BODY = "{\"action\":\"PONG\"}";
    private static final String NOT_BASE64 = "%%%";
    private static final long OTHER_TIMESTAMP = 1765420001L;
    private static final int FLIPPED_BIT = 1;

    @Test
    public void authenticate_SignedEnvelope_Accepts() throws Exception {
        ProxyEnvelope envelope = TestProxySigner.envelopeFor(TestProxySigner.PING_BODY);

        assertDoesNotThrow(() -> authenticator().authenticate(envelope));
    }

    @Test
    public void authenticate_OneBitFlippedInSignature_ThrowsRequestRejectedException() throws Exception {
        ProxyEnvelope signed = TestProxySigner.envelopeFor(TestProxySigner.PING_BODY);
        byte[] signature = Base64.getDecoder().decode(signed.getSignature());
        signature[0] ^= FLIPPED_BIT;
        ProxyEnvelope tampered = new ProxyEnvelope(signed.getKeyId(), signed.getTimestamp(), signed.getNonce(),
                signed.getBody(), Base64.getEncoder().encodeToString(signature));

        assertThrows(RequestRejectedException.class, () -> authenticator().authenticate(tampered));
    }

    @Test
    public void authenticate_AlteredBody_ThrowsRequestRejectedException() throws Exception {
        ProxyEnvelope signed = TestProxySigner.envelopeFor(TestProxySigner.PING_BODY);
        ProxyEnvelope tampered = new ProxyEnvelope(signed.getKeyId(), signed.getTimestamp(), signed.getNonce(),
                ALTERED_BODY, signed.getSignature());

        assertThrows(RequestRejectedException.class, () -> authenticator().authenticate(tampered));
    }

    @Test
    public void authenticate_AlteredTimestamp_ThrowsRequestRejectedException() throws Exception {
        ProxyEnvelope signed = TestProxySigner.envelopeFor(TestProxySigner.PING_BODY);
        ProxyEnvelope tampered = new ProxyEnvelope(signed.getKeyId(), OTHER_TIMESTAMP, signed.getNonce(),
                signed.getBody(), signed.getSignature());

        assertThrows(RequestRejectedException.class, () -> authenticator().authenticate(tampered));
    }

    @Test
    public void authenticate_UnknownKeyId_ThrowsRequestRejectedException() throws Exception {
        ProxyEnvelope signed = TestProxySigner.envelopeFor(TestProxySigner.PING_BODY);
        ProxyEnvelope foreign = new ProxyEnvelope(OTHER_KEY_ID, signed.getTimestamp(), signed.getNonce(),
                signed.getBody(), signed.getSignature());

        assertThrows(RequestRejectedException.class, () -> authenticator().authenticate(foreign));
    }

    @Test
    public void authenticate_SignatureNotBase64_ThrowsRequestRejectedException() throws Exception {
        ProxyEnvelope signed = TestProxySigner.envelopeFor(TestProxySigner.PING_BODY);
        ProxyEnvelope malformed = new ProxyEnvelope(signed.getKeyId(), signed.getTimestamp(), signed.getNonce(),
                signed.getBody(), NOT_BASE64);

        assertThrows(RequestRejectedException.class, () -> authenticator().authenticate(malformed));
    }

    private ProxyAuthenticator authenticator() throws Exception {
        AccessKeyId keyId = TestProxySigner.keyId();

        return new ProxyAuthenticator(keyId, new MessageAuthenticator(TestProxySigner.key()));
    }
}
