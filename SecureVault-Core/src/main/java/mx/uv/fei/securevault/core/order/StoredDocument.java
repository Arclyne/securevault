package mx.uv.fei.securevault.core.order;


final class StoredDocument {

    private final int index;
    private final byte[] name;
    private final String hash;
    private final byte[] content;

    StoredDocument(int index, byte[] name, String hash, byte[] content) {
        this.index = index;
        this.name = name;
        this.hash = hash;
        this.content = content;
    }

    int getIndex() {
        return index;
    }

    byte[] getName() {
        return name;
    }

    String getHash() {
        return hash;
    }

    byte[] getContent() {
        return content;
    }
}
