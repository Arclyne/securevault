package mx.uv.fei.securevault.core.order;


import mx.uv.fei.securevault.core.domain.DocumentHash;
import mx.uv.fei.securevault.core.domain.DocumentIndex;


final class SealedDocument {

    private final DocumentIndex index;
    private final byte[] name;
    private final DocumentHash hash;
    private final byte[] content;

    SealedDocument(DocumentIndex index, byte[] name, DocumentHash hash, byte[] content) {
        this.index = index;
        this.name = name;
        this.hash = hash;
        this.content = content;
    }

    DocumentIndex getIndex() {
        return index;
    }

    byte[] getName() {
        return name;
    }

    DocumentHash getHash() {
        return hash;
    }

    byte[] getContent() {
        return content;
    }
}
