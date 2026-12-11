package mx.uv.fei.securevault.core.provisioning;


public final class Base32 {

    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final int BITS_PER_CHARACTER = 5;
    private static final int CHARACTER_MASK = 0x1F;
    private static final int BYTE_MASK = 0xFF;

    private Base32() {
    }

    public static String encode(byte[] data) {
        StringBuilder encoded = new StringBuilder();
        int buffer = 0;
        int bitsInBuffer = 0;
        for (byte value : data) {
            buffer = (buffer << Byte.SIZE) | (value & BYTE_MASK);
            bitsInBuffer += Byte.SIZE;
            while (bitsInBuffer >= BITS_PER_CHARACTER) {
                bitsInBuffer -= BITS_PER_CHARACTER;
                encoded.append(ALPHABET.charAt((buffer >> bitsInBuffer) & CHARACTER_MASK));
            }
        }
        if (bitsInBuffer > 0) {
            encoded.append(ALPHABET.charAt((buffer << (BITS_PER_CHARACTER - bitsInBuffer)) & CHARACTER_MASK));
        }

        return encoded.toString();
    }
}
