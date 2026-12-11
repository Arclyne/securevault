package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertThrows;

import mx.uv.fei.securevault.core.config.TestAppConfigBuilder;
import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import org.junit.jupiter.api.Test;


public class AuditChainInspectorTest {

    private static final String UNREACHABLE_DATABASE_URL = "jdbc:mysql://127.0.0.1:1/securevault";

    @Test
    public void inspect_UnreachableDatabase_ThrowsAuditFailureException() {
        AuditChainInspector inspector = AuditLogFactory.createInspector(
                new TestAppConfigBuilder().withDatabaseUrl(UNREACHABLE_DATABASE_URL).build());

        assertThrows(AuditFailureException.class, inspector::inspect);
    }
}
