package mx.uv.fei.securevault.core.security;


import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import mx.uv.fei.securevault.core.domain.TotpCode;


public final class TotpVerifier {

    public static final String ALGORITHM = "HmacSHA1";
    public static final int SECRET_BYTES = 20;
    public static final int STEP_SECONDS = 30;
    public static final int ALLOWED_DRIFT_STEPS = 1;
    private static final int DECIMAL_BASE = 10;
    private static final int CODE_MODULUS = (int) Math.pow(DECIMAL_BASE, TotpCode.LENGTH);
    private static final String CODE_FORMAT = "%0" + TotpCode.LENGTH + "d";
    private static final int OFFSET_MASK = 0x0F;
    private static final int POSITIVE_MASK = 0x7FFFFFFF;

    public static long stepAt(Instant instant) {
        return instant.getEpochSecond() / STEP_SECONDS;
    }

    public Optional<Long> matchingStep(byte[] secret, TotpCode code, Instant now) throws GeneralSecurityException {
        byte[] received = code.getValue().getBytes(StandardCharsets.US_ASCII);
        long currentStep = stepAt(now);
        Optional<Long> match = Optional.empty();
        for (long step = currentStep - ALLOWED_DRIFT_STEPS; step <= currentStep + ALLOWED_DRIFT_STEPS; step++) {
            byte[] expected = generate(secret, step).getBytes(StandardCharsets.US_ASCII);
            if (MessageDigest.isEqual(expected, received)) {
                match = Optional.of(step);
            }
        }

        return match;
    }

    public String generate(byte[] secret, long step) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(ALGORITHM);
        mac.init(new SecretKeySpec(secret, ALGORITHM));
        byte[] hash = mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(step).array());
        int offset = hash[hash.length - 1] & OFFSET_MASK;
        int truncated = ByteBuffer.wrap(hash, offset, Integer.BYTES).getInt() & POSITIVE_MASK;

        return String.format(Locale.ROOT, CODE_FORMAT, truncated % CODE_MODULUS);
    }
}
