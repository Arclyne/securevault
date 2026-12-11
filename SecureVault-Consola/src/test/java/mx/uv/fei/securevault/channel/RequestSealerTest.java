package mx.uv.fei.securevault.channel;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.GeneralSecurityException;

import org.junit.jupiter.api.Test;


class RequestSealerTest {

    private final RequestSealer sealer = TestChannel.sealer();

    @Test
    void seal_LoginBody_HidesUsername() throws GeneralSecurityException {
        SealedRequest request = sealer.seal(TestChannel.BODY);

        assertFalse(request.getLine().contains(TestChannel.USERNAME));
    }

    @Test
    void seal_SameBodyTwice_ProducesDifferentLines() throws GeneralSecurityException {
        SealedRequest first = sealer.seal(TestChannel.BODY);

        SealedRequest second = sealer.seal(TestChannel.BODY);

        assertNotEquals(first.getLine(), second.getLine());
    }

    @Test
    void seal_NullBody_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> sealer.seal(null));
    }
}
