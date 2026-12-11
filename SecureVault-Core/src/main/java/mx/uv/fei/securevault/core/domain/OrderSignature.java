package mx.uv.fei.securevault.core.domain;


public final class OrderSignature {

    public static final int MIN_KEY_BITS = 2048;
    public static final int MAX_KEY_BITS = 4096;
    public static final int MIN_BYTES = MIN_KEY_BITS / Byte.SIZE;
    public static final int MAX_BYTES = MAX_KEY_BITS / Byte.SIZE;
    private static final String INVALID_LENGTH_MESSAGE = "Signature length does not match an allowed RSA key size";

    private final byte[] value;

    private OrderSignature(byte[] value) {
        this.value = value;
    }

    public static OrderSignature of(byte[] signature) {
        if (signature == null || signature.length < MIN_BYTES || signature.length > MAX_BYTES) {
            throw new IllegalArgumentException(INVALID_LENGTH_MESSAGE);
        }

        return new OrderSignature(signature.clone());
    }

    public byte[] getBytes() {
        return value.clone();
    }
}
