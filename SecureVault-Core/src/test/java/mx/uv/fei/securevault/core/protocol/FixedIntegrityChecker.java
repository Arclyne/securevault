package mx.uv.fei.securevault.core.protocol;


import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.session.SessionClaims;


public final class FixedIntegrityChecker implements IntegrityChecker {

    public static final String INTACT_STATUS = "INTACT";
    private static final String UNAVAILABLE_MESSAGE = "Audit log unavailable";

    private final List<SessionClaims> checkers = new ArrayList<>();
    private ChainReport report = new ChainReport(INTACT_STATUS, true, Optional.empty(), true);
    private boolean unavailable;

    public void reportWith(ChainReport fixed) {
        report = fixed;
    }

    public void breakStorage() {
        unavailable = true;
    }

    public List<SessionClaims> getCheckers() {
        return new ArrayList<>(checkers);
    }

    @Override
    public ChainReport verifyChain(SessionClaims session, String sourceIp) throws AuditFailureException {
        checkers.add(session);
        if (unavailable) {
            throw new AuditFailureException(UNAVAILABLE_MESSAGE, new IllegalStateException(UNAVAILABLE_MESSAGE));
        }

        return report;
    }
}
