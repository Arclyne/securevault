package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class OrderIntegrityAuditor implements OrderIntegrity {

    private static final Logger log = LoggerFactory.getLogger(OrderIntegrityAuditor.class);
    private static final String UNREADABLE_ROW_LOG = "Order row {} could not be read: {}";
    private static final int VALIDITY_TIMEOUT_SECONDS = 2;

    private final ConnectionSource connections;
    private final OrderAuditLookup lookup;
    private final OrderOpener opener;
    private final DecisionSignatureCheck decisionCheck;

    public OrderIntegrityAuditor(DatabaseConnectionFactory connectionFactory, FieldCipher cipher,
                                 SignatureVerifier verifier) {
        this(connectionFactory::open, new StoredOrderRepository(), new OrderOpener(cipher, verifier),
                new DecisionSignatureCheck(verifier));
    }

    OrderIntegrityAuditor(ConnectionSource connections, OrderAuditLookup lookup, OrderOpener opener,
                          DecisionSignatureCheck decisionCheck) {
        this.connections = connections;
        this.lookup = lookup;
        this.opener = opener;
        this.decisionCheck = decisionCheck;
    }

    @Override
    public List<OrderVerdict> verifyAll() throws SQLException, GeneralSecurityException {
        List<OrderVerdict> verdicts = new ArrayList<>();
        try (Connection connection = connections.open()) {
            for (long orderId : lookup.findOrderIds(connection)) {
                verdicts.add(verdictFor(connection, orderId));
            }
        }

        return verdicts;
    }

    private OrderVerdict verdictFor(Connection connection, long orderId)
            throws SQLException, GeneralSecurityException {
        OrderVerdict verdict;
        try {
            verdict = inspect(lookup.findForAudit(connection, orderId), orderId);
        } catch (SQLException e) {
            if (!connection.isValid(VALIDITY_TIMEOUT_SECONDS)) {
                throw e;
            }
            log.warn(UNREADABLE_ROW_LOG, orderId, e.getMessage());
            verdict = OrderVerdict.unreadable(orderId);
        }

        return verdict;
    }

    private OrderVerdict inspect(Optional<AuditedOrder> audited, long orderId) throws GeneralSecurityException {
        OrderVerdict verdict = OrderVerdict.vanished(orderId);
        if (audited.isPresent()) {
            verdict = verdictOf(audited.get(), orderId);
        }

        return verdict;
    }

    private OrderVerdict verdictOf(AuditedOrder audited, long orderId) throws GeneralSecurityException {
        OrderVerdict verdict;
        try {
            OpenedOrder opened = opener.open(audited.getOrder());
            decisionCheck.requireSigned(opened, audited.getDecision());
            verdict = OrderVerdict.correct(orderId, opened.getOrder().getFolio().getValue());
        } catch (OrderTamperedException e) {
            verdict = OrderVerdict.corrupt(orderId, e.getFolio(), e.getTampering());
        }

        return verdict;
    }
}
