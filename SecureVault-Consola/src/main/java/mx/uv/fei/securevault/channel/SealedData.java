package mx.uv.fei.securevault.channel;


import java.util.Arrays;


public final class SealedData {

    private final byte[] iv;
    private final byte[] ciphertext;

    public SealedData(byte[] iv, byte[] ciphertext) {
        this.iv = Arrays.copyOf(iv, iv.length);
        this.ciphertext = Arrays.copyOf(ciphertext, ciphertext.length);
    }

    public byte[] getIv() {
        return Arrays.copyOf(iv, iv.length);
    }

    public byte[] getCiphertext() {
        return Arrays.copyOf(ciphertext, ciphertext.length);
    }
}
