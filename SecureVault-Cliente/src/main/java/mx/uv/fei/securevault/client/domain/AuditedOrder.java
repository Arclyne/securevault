package mx.uv.fei.securevault.client.domain;


public final class AuditedOrder {

    private final long id;
    private final String folio;
    private final boolean correct;
    private final String tampering;

    public AuditedOrder(long id, String folio, boolean correct, String tampering) {
        this.id = id;
        this.folio = folio;
        this.correct = correct;
        this.tampering = tampering;
    }

    public long getId() {
        return id;
    }

    public String getFolio() {
        return folio;
    }

    public boolean isCorrect() {
        return correct;
    }

    public String getTampering() {
        return tampering;
    }
}
