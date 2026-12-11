package mx.uv.fei.securevault.core.provisioning;


import java.util.Base64;
import java.util.Locale;

import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.TotpVerifier;


public final class TotpEnrollment {

    public static final String SQL_USE_DATABASE = "USE securevault;";
    private static final String SQL_UPDATE_TOTP_SECRET = "UPDATE usuarios SET totp_secreto_cifrado = FROM_BASE64('%s'), "
            + "totp_ultimo_paso = NULL WHERE usuario = '%s';";
    private static final String AUTHENTICATOR_LINE = "%s %s otpauth://totp/SecureVault:%s?secret=%s"
            + "&issuer=SecureVault&algorithm=SHA1&digits=%d&period=%d";

    private final Username username;
    private final byte[] sealedSecret;
    private final String base32Secret;

    public TotpEnrollment(Username username, byte[] sealedSecret, String base32Secret) {
        this.username = username;
        this.sealedSecret = sealedSecret.clone();
        this.base32Secret = base32Secret;
    }

    public Username getUsername() {
        return username;
    }

    public byte[] getSealedSecret() {
        return sealedSecret.clone();
    }

    public String getBase32Secret() {
        return base32Secret;
    }

    public String toSqlStatement() {
        return String.format(Locale.ROOT, SQL_UPDATE_TOTP_SECRET, Base64.getEncoder().encodeToString(sealedSecret),
                username.getValue());
    }

    public String toAuthenticatorLine() {
        return String.format(Locale.ROOT, AUTHENTICATOR_LINE, username.getValue(), base32Secret, username.getValue(),
                base32Secret, TotpCode.LENGTH, TotpVerifier.STEP_SECONDS);
    }
}
