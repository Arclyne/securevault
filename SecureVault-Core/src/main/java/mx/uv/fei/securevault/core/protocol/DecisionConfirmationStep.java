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


public final class DecisionConfirmationStep {

    private static final Set<ConfirmationOutcome> ENDS_SESSION = EnumSet.of(ConfirmationOutcome.UNKNOWN_USER,
            ConfirmationOutcome.INACTIVE, ConfirmationOutcome.LOCKED, ConfirmationOutcome.ACCOUNT_LOCKED);
    private static final String CONFIRMATION_FAILED_MESSAGE = "Second factor could not be checked";

    private final TotpConfirmation confirmation;
    private final RevocationStore revocations;

    public DecisionConfirmationStep(TotpConfirmation confirmation, RevocationStore revocations) {
        this.confirmation = confirmation;
        this.revocations = revocations;
    }

    void confirm(SessionClaims session, SignedDecision decision, TotpCode code) throws RequestRejectedException {
        ConfirmationOutcome outcome = outcomeOf(session, code);
        if (outcome != ConfirmationOutcome.CONFIRMED) {
            endSessionIfNeeded(session, outcome);
            throw new DecisionRejectedException(ErrorCategory.AUTHENTICATION,
                    new DecisionRejection(session.getUsername(), decision.getFolio(), outcome.name()));
        }
    }

    private ConfirmationOutcome outcomeOf(SessionClaims session, TotpCode code) throws RequestRejectedException {
        ConfirmationOutcome outcome;
        try {
            outcome = confirmation.confirm(session.getUsername(), code);
        } catch (SQLException | GeneralSecurityException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, CONFIRMATION_FAILED_MESSAGE, e);
        }

        return outcome;
    }

    private void endSessionIfNeeded(SessionClaims session, ConfirmationOutcome outcome)
            throws RequestRejectedException {
        if (ENDS_SESSION.contains(outcome)) {
            try {
                revocations.revoke(session);
            } catch (SQLException e) {
                throw new RequestRejectedException(ErrorCategory.INTERNAL, CONFIRMATION_FAILED_MESSAGE, e);
            }
        }
    }
}
