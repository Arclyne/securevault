package mx.uv.fei.securevault.core.audit;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Optional;

import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class AuditChain implements AuditEntryAppender {

    private static final Logger log = LoggerFactory.getLogger(AuditChain.class);
    private static final String ANCHOR_NOT_SAVED_MESSAGE =
            "Audit entry committed but the anchor file could not be updated";
    private static final String ROLLBACK_FAILED_MESSAGE =
            "Rollback failed; closing the connection discards the transaction";
    private static final String ANCHOR_MISMATCH_MESSAGE =
            "Audit anchor does not match the latest entry; refusing to extend a tampered chain";

    private final AuditLogRepository repository;
    private final AuditEntryHasher hasher;
    private final AuditAnchor anchor;

    public AuditChain(AuditLogRepository repository, AuditEntryHasher hasher, AuditAnchor anchor) {
        this.repository = repository;
        this.hasher = hasher;
        this.anchor = anchor;
    }

    @Override
    public synchronized String append(AuditLogEntry entry) throws SQLException, IOException, GeneralSecurityException {
        String currentHash;
        try (Connection connection = repository.openConnection()) {
            currentHash = link(connection, entry);
        }
        saveAnchorAfterCommit(currentHash);

        return currentHash;
    }

    public synchronized AuditVerification inspectWith(AuditChainInspector inspector) throws AuditFailureException {
        return inspector.inspect();
    }

    @Override
    public synchronized <E extends Exception> String appendAfter(AuditedTransaction<E> transaction)
            throws SQLException, IOException, GeneralSecurityException, E {
        String currentHash;
        try (Connection connection = repository.openConnection()) {
            currentHash = commitWithEntry(connection, transaction);
        }
        saveAnchorAfterCommit(currentHash);

        return currentHash;
    }

    private <E extends Exception> String commitWithEntry(Connection connection, AuditedTransaction<E> transaction)
            throws SQLException, IOException, GeneralSecurityException, E {
        connection.setAutoCommit(false);
        boolean committed = false;
        String currentHash;
        try {
            currentHash = link(connection, transaction.run(connection));
            connection.commit();
            committed = true;
        } finally {
            if (!committed) {
                rollbackQuietly(connection);
            }
        }

        return currentHash;
    }

    private void saveAnchorAfterCommit(String currentHash) {
        try {
            anchor.saveLatestHash(currentHash);
        } catch (IOException e) {
            log.error(ANCHOR_NOT_SAVED_MESSAGE, e);
        }
    }

    private static void rollbackQuietly(Connection connection) {
        try {
            connection.rollback();
        } catch (SQLException e) {
            log.warn(ROLLBACK_FAILED_MESSAGE, e);
        }
    }

    private String link(Connection connection, AuditLogEntry entry)
            throws SQLException, IOException, GeneralSecurityException {
        Optional<AuditLogRecord> latestRecord = repository.findLatestRecord(connection);
        requireAnchorMatches(latestRecord, anchor.readLatestHash());
        String previousHash = latestRecord.map(AuditLogRecord::getCurrentHash).orElse(AuditEntryHasher.GENESIS_HASH);
        String currentHash = hasher.hash(entry, previousHash);
        repository.insert(connection, new ChainLink(entry, previousHash, currentHash));

        return currentHash;
    }

    private void requireAnchorMatches(Optional<AuditLogRecord> latestRecord, Optional<String> anchorHash) {
        boolean freshChain = !latestRecord.isPresent() && !anchorHash.isPresent();
        boolean anchorCurrent = latestRecord.isPresent() && anchorHash.isPresent()
                && isCurrentOrOneBehind(latestRecord.get(), anchorHash.get());
        if (!freshChain && !anchorCurrent) {
            throw new IllegalStateException(ANCHOR_MISMATCH_MESSAGE);
        }
    }

    private boolean isCurrentOrOneBehind(AuditLogRecord latestRecord, String anchorHash) {
        return anchorHash.equals(latestRecord.getCurrentHash()) || anchorHash.equals(latestRecord.getPreviousHash());
    }
}
