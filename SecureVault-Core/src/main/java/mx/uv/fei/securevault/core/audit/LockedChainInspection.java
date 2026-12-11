package mx.uv.fei.securevault.core.audit;


import mx.uv.fei.securevault.core.protocol.AuditFailureException;


public final class LockedChainInspection implements ChainInspection {

    private final AuditChain chain;
    private final AuditChainInspector inspector;

    public LockedChainInspection(AuditChain chain, AuditChainInspector inspector) {
        this.chain = chain;
        this.inspector = inspector;
    }

    @Override
    public AuditVerification inspect() throws AuditFailureException {
        return chain.inspectWith(inspector);
    }
}
