package mx.uv.fei.securevault.core.provisioning;


import java.security.GeneralSecurityException;
import java.security.SecureRandom;

import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.Secret;
import mx.uv.fei.securevault.core.security.TotpVerifier;
import mx.uv.fei.securevault.core.user.SecondFactor;


public final class TotpProvisioner {

    private final FieldCipher cipher;
    private final SecureRandom random;

    public TotpProvisioner(FieldCipher cipher) {
        this.cipher = cipher;
        this.random = new SecureRandom();
    }

    public TotpEnrollment enroll(Username username) throws GeneralSecurityException {
        byte[] secret = new byte[TotpVerifier.SECRET_BYTES];
        TotpEnrollment enrollment;
        try {
            random.nextBytes(secret);
            byte[] sealedSecret = cipher.encrypt(secret, SecondFactor.secretLocationOf(username));
            enrollment = new TotpEnrollment(username, sealedSecret, Base32.encode(secret));
        } finally {
            Secret.wipe(secret);
        }

        return enrollment;
    }
}
