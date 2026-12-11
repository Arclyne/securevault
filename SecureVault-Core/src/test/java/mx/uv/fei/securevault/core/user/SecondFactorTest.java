package mx.uv.fei.securevault.core.user;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import javax.crypto.AEADBadTagException;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.StoredPassword;
import mx.uv.fei.securevault.core.security.TestTotp;
import mx.uv.fei.securevault.core.security.TotpVerifier;
import org.junit.jupiter.api.Test;


public class SecondFactorTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00Z");
    private static final Duration TEN_MINUTES = Duration.ofMinutes(10);
    private static final Username OWNER = Username.of("autorizador1");
    private static final Username OTHER_USER = Username.of("autorizador2");
    private static final String EXPECTED_LOCATION = "usuarios\ntotp_secreto_cifrado\nautorizador1";
    private static final long USER_ID = 3L;
    private static final int MIN_ITERATIONS = StoredPassword.MIN_ITERATIONS;

    private final SecondFactor secondFactor = TestTotp.secondFactor();

    @Test
    public void secretLocationOf_Username_BindsUsersTableColumnAndUsername() {
        byte[] associatedData = SecondFactor.secretLocationOf(OWNER).toAssociatedData();

        assertArrayEquals(EXPECTED_LOCATION.getBytes(StandardCharsets.UTF_8), associatedData);
    }

    @Test
    public void matchingStep_RightCode_ReturnsCurrentStep() throws Exception {
        UserCredentials account = accountWith(Optional.of(TestTotp.sealedSecretFor(OWNER)));

        Optional<Long> step = secondFactor.matchingStep(account, TotpCode.of(TestTotp.codeAt(NOW)), NOW);

        assertEquals(Optional.of(TotpVerifier.stepAt(NOW)), step);
    }

    @Test
    public void matchingStep_WrongCode_ReturnsEmpty() throws Exception {
        UserCredentials account = accountWith(Optional.of(TestTotp.sealedSecretFor(OWNER)));
        TotpCode laterCode = TotpCode.of(TestTotp.codeAt(NOW.plus(TEN_MINUTES)));

        Optional<Long> step = secondFactor.matchingStep(account, laterCode, NOW);

        assertEquals(Optional.empty(), step);
    }

    @Test
    public void matchingStep_AccountWithoutSecret_ReturnsEmpty() throws Exception {
        UserCredentials account = accountWith(Optional.empty());

        Optional<Long> step = secondFactor.matchingStep(account, TotpCode.of(TestTotp.codeAt(NOW)), NOW);

        assertEquals(Optional.empty(), step);
    }

    @Test
    public void matchingStep_SecretSealedForOtherUser_ThrowsAeadBadTagException() throws Exception {
        UserCredentials account = accountWith(Optional.of(TestTotp.sealedSecretFor(OTHER_USER)));
        TotpCode code = TotpCode.of(TestTotp.codeAt(NOW));

        assertThrows(AEADBadTagException.class, () -> secondFactor.matchingStep(account, code, NOW));
    }

    private UserCredentials accountWith(Optional<byte[]> sealedSecret) {
        StoredPassword storedPassword = new StoredPassword(new byte[StoredPassword.HASH_LENGTH],
                new byte[StoredPassword.SALT_LENGTH], MIN_ITERATIONS);

        return new UserCredentials(USER_ID, OWNER, Role.AUTHORIZER, storedPassword, 0, Optional.empty(), true,
                sealedSecret);
    }
}
