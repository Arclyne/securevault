package mx.uv.fei.securevault.channel;


import java.util.Arrays;


public final class RequestFrame {

    private final byte[] wrappedKey;
    private final SealedData sealedData;

    public RequestFrame(byte[] wrappedKey, SealedData sealedData) {
        this.wrappedKey = Arrays.copyOf(wrappedKey, wrappedKey.length);
        this.sealedData = sealedData;
    }

    public byte[] getWrappedKey() {
        return Arrays.copyOf(wrappedKey, wrappedKey.length);
    }

    public SealedData getSealedData() {
        return sealedData;
    }
}
