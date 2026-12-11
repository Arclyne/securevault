package mx.uv.fei.securevault.client.domain;

import java.util.Arrays;

import mx.uv.fei.securevault.client.crypto.Sha256Hasher;


public final class ReceivedDocument {

    private final String name;
    private final String hash;
    private final byte[] content;

    public ReceivedDocument(String name, String hash, byte[] content) {
        this.name = name;
        this.hash = hash;
        this.content = Arrays.copyOf(content, content.length);
    }

    public boolean matchesHash() {
        return hash.equals(Sha256Hasher.hashToHex(content));
    }

    public String getName() {
        return name;
    }

    public String getHash() {
        return hash;
    }

    public byte[] getContent() {
        return Arrays.copyOf(content, content.length);
    }
}
