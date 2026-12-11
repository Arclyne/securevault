package mx.uv.fei.securevault.core.audit;


final class RefusingAuditAppender implements AuditEntryAppender {

    private static final String REFUSED_MESSAGE = "Audit anchor does not match the latest entry";

    @Override
    public String append(AuditLogEntry entry) {
        throw new IllegalStateException(REFUSED_MESSAGE);
    }

    @Override
    public <E extends Exception> String appendAfter(AuditedTransaction<E> transaction) {
        throw new IllegalStateException(REFUSED_MESSAGE);
    }
}
