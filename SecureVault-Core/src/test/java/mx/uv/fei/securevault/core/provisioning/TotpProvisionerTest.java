package mx.uv.fei.securevault.core.provisioning;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import javax.crypto.AEADBadTagException;

import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import mx.uv.fei.securevault.core.security.TotpVerifier;
import mx.uv.fei.securevault.core.user.SecondFactor;
import org.junit.jupiter.api.Test;


public class TotpProvisionerTest {

    private static final Username USERNAME = Username.of("autorizador1");
    private static final Username OTHER_USERNAME = Username.of("autorizador2");

    private final FieldCipher cipher = new FieldCipher(TestSecretKeys.dataKey());
    private final TotpProvisioner provisioner = new TotpProvisioner(cipher);

    @Test
    public void enroll_User_SealsSecretShownInBase32() throws Exception {
        TotpEnrollment enrollment = provisioner.enroll(USERNAME);

        byte[] secret = cipher.decrypt(enrollment.getSealedSecret(), SecondFactor.secretLocationOf(USERNAME));

        assertEquals(enrollment.getBase32Secret(), Base32.encode(secret));
    }

    @Test
    public void enroll_User_GeneratesSecretOfRecommendedLength() throws Exception {
        TotpEnrollment enrollment = provisioner.enroll(USERNAME);

        byte[] secret = cipher.decrypt(enrollment.getSealedSecret(), SecondFactor.secretLocationOf(USERNAME));

        assertEquals(TotpVerifier.SECRET_BYTES, secret.length);
    }

    @Test
    public void enroll_SameUserTwice_GeneratesDifferentSecrets() throws Exception {
        TotpEnrollment first = provisioner.enroll(USERNAME);

        TotpEnrollment second = provisioner.enroll(USERNAME);

        assertNotEquals(first.getBase32Secret(), second.getBase32Secret());
    }

    @Test
    public void enroll_User_BindsSecretToThatUser() throws Exception {
        TotpEnrollment enrollment = provisioner.enroll(USERNAME);

        assertThrows(AEADBadTagException.class,
                () -> cipher.decrypt(enrollment.getSealedSecret(), SecondFactor.secretLocationOf(OTHER_USERNAME)));
    }
}
