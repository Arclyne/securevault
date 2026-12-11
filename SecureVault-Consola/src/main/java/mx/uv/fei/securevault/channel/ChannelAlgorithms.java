package mx.uv.fei.securevault.channel;


import java.nio.charset.StandardCharsets;
import java.security.spec.MGF1ParameterSpec;

import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;


public final class ChannelAlgorithms {

    public static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPPadding";
    public static final String OAEP_DIGEST = "SHA-256";
    public static final String OAEP_MASK_FUNCTION = "MGF1";
    public static final OAEPParameterSpec OAEP_PARAMETERS = new OAEPParameterSpec(OAEP_DIGEST, OAEP_MASK_FUNCTION,
            MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    public static final int RSA_KEY_BITS = 2048;
    public static final int WRAPPED_KEY_BYTES = RSA_KEY_BITS / Byte.SIZE;
    public static final String AES_ALGORITHM = "AES";
    public static final String AES_TRANSFORMATION = "AES/GCM/NoPadding";
    public static final int AES_KEY_BITS = 256;
    public static final int IV_BYTES = 12;
    public static final int TAG_BITS = 128;

    private static final String REQUEST_LABEL = "SV-REQ";
    private static final String RESPONSE_LABEL = "SV-RES";

    private ChannelAlgorithms() {
    }

    public static byte[] requestAad() {
        return REQUEST_LABEL.getBytes(StandardCharsets.US_ASCII);
    }

    public static byte[] responseAad() {
        return RESPONSE_LABEL.getBytes(StandardCharsets.US_ASCII);
    }
}
