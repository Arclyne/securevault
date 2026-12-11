package mx.uv.fei.securevault.proxy.intake;


import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.NoSuchAlgorithmException;

import org.junit.jupiter.api.Test;


class CryptoPolicyTest {

    @Test
    void allowsChannelAes_ModernJvm_ReturnsTrue() throws NoSuchAlgorithmException {
        boolean allowed = CryptoPolicy.allowsChannelAes();

        assertTrue(allowed);
    }
}
