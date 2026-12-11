package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.EnumSet;
import java.util.Set;

import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.order.SignedDecision;
import mx.uv.fei.securevault.core.session.RevocationStore;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.user.ConfirmationOutcome;
import mx.uv.fei.securevault.core.user.TotpConfirmation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class DecisionConfirmationStep {

    private static final Set<ConfirmationOutcome> ENDS_SESSION = EnumSet.of(ConfirmationOutcome.UNKNOWN_USER,
            ConfirmationOutcome.INACTIVE, ConfirmationOutcome.LOCKED, ConfirmationOutcome.ACCOUNT_LOCKED);
    public static final String CONFIRMATION_FAILED_REASON = "CONFIRMATION_FAILED";
    public static final String SESSION_NOT_REVOKED_SUFFIX = "_SESSION_NOT_REVOKED";
    private static final Logger log = LoggerFactory.getLogger(DecisionConfirmationStep.class);
    private static final String REVOCATION_FAILED_LOG = "Session could not be revoked after a failed confirmation";

    private final TotpConfirmation confirmation;
    private final RevocationStore revocations;

    public DecisionConfirmationStep(TotpConfirmation confirmation, RevocationStore revocations) {
        this.confirmation = confirmation;
        this.revocations = revocations;
    }

    void confirm(SessionClaims session, SignedDecision decision, TotpCode code) throws RequestRejectedException {
        ConfirmationOutcome outcome = outcomeOf(session, decision, code);
        if (outcome != ConfirmationOutcome.CONFIRMED) {
            throw new DecisionRejectedException(ErrorCategory.AUTHENTICATION,
                    DecisionRejection.of(session, decision, endSessionIfNeeded(session, outcome)));
        }
    }

    private ConfirmationOutcome outcomeOf(SessionClaims session, SignedDecision decision, TotpCode code)
            throws RequestRejectedException {
        ConfirmationOutcome outcome;
        try {
            outcome = confirmation.confirm(session.getUsername(), code);
        } catch (SQLException | GeneralSecurityException | IllegalStateException e) {
            throw new DecisionRejectedException(ErrorCategory.INTERNAL,
                    DecisionRejection.of(session, decision, CONFIRMATION_FAILED_REASON), e);
        }

        return outcome;
    }

    private String endSessionIfNeeded(SessionClaims session, ConfirmationOutcome outcome) {
        String reason = outcome.name();
        if (ENDS_SESSION.contains(outcome)) {
            try {
                revocations.revoke(session);
            } catch (SQLException e) {
                log.error(REVOCATION_FAILED_LOG, e);
                reason = reason + SESSION_NOT_REVOKED_SUFFIX;
            }
        }

        return reason;
    }
}
