package mx.uv.fei.securevault.proxy.intake;


final class NonceExpiry implements Comparable<NonceExpiry> {

    private final long expiresAtSeconds;
    private final String nonce;

    NonceExpiry(long expiresAtSeconds, String nonce) {
        this.expiresAtSeconds = expiresAtSeconds;
        this.nonce = nonce;
    }

    long getExpiresAtSeconds() {
        return expiresAtSeconds;
    }

    String getNonce() {
        return nonce;
    }

    @Override
    public int compareTo(NonceExpiry other) {
        return Long.compare(expiresAtSeconds, other.expiresAtSeconds);
    }
}
