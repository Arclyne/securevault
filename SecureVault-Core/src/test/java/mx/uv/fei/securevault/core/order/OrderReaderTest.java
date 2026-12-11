package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Collections;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class OrderReaderTest {

    private static final String UNKNOWN_FOLIO = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
    private static final String INVALID_FOLIO = "not-a-folio";
    private static final int NO_ORDERS = 0;
    private static final int ONE_CONNECTION = 1;

    private InMemoryOrderLookup lookup;
    private RecordingConnections connections;
    private OrderReader reader;
    private StoredOrderBuilder fixed;

    @BeforeEach
    public void createReader() throws Exception {
        lookup = new InMemoryOrderLookup();
        connections = new RecordingConnections();
        reader = new OrderReader(connections, lookup,
                new OrderOpener(new FieldCipher(TestSecretKeys.dataKey()), new SignatureVerifier()));
        fixed = StoredOrderBuilder.fixedVector();
    }

    @Test
    public void pending_StoredSummary_ReturnsItsFolio() throws Exception {
        lookup.addPending(fixed.buildSummary());

        assertEquals(TestOrders.FOLIO, reader.pending().getSummaries().get(0).getFolio().getValue());
    }

    @Test
    public void pending_NoOrders_ReturnsEmptyList() throws Exception {
        assertEquals(NO_ORDERS, reader.pending().getSummaries().size());
    }

    @Test
    public void pending_AnyCall_RequestsAtMostTheMaximum() throws Exception {
        reader.pending();

        assertEquals(Collections.singletonList(OrderReader.MAX_PENDING_ORDERS), lookup.getRequestedLimits());
    }

    @Test
    public void pending_InvalidStoredFolio_SkipsIt() throws Exception {
        lookup.addPending(fixed.withFolio(INVALID_FOLIO).buildSummary());

        assertEquals(NO_ORDERS, reader.pending().getSummaries().size());
    }

    @Test
    public void pending_InvalidStoredFolio_ReportsTampering() throws Exception {
        lookup.addPending(fixed.withFolio(INVALID_FOLIO).buildSummary());

        assertEquals(OrderTampering.INVALID_VALUE, reader.pending().getSkipped().get(0).getTampering());
    }

    @Test
    public void pending_TamperedBeforeValid_ReturnsValidOne() throws Exception {
        lookup.addPending(fixed.withFolio(INVALID_FOLIO).buildSummary());
        lookup.addPending(StoredOrderBuilder.fixedVector().buildSummary());

        assertEquals(TestOrders.FOLIO, reader.pending().getSummaries().get(0).getFolio().getValue());
    }

    @Test
    public void pending_AnyCall_ClosesConnection() throws Exception {
        reader.pending();

        assertEquals(ONE_CONNECTION, connections.getClosed());
    }

    @Test
    public void pending_LookupFails_ClosesConnection() throws Exception {
        lookup.breakDatabase();

        attempt(reader::pending);

        assertEquals(ONE_CONNECTION, connections.getClosed());
    }

    @Test
    public void find_AnyCall_ClosesConnection() throws Exception {
        reader.find(Folio.of(UNKNOWN_FOLIO));

        assertEquals(ONE_CONNECTION, connections.getClosed());
    }

    @Test
    public void find_LookupFails_ClosesConnection() throws Exception {
        lookup.breakDatabase();

        attempt(() -> reader.find(Folio.of(UNKNOWN_FOLIO)));

        assertEquals(ONE_CONNECTION, connections.getClosed());
    }

    @Test
    public void find_TamperedOrder_ClosesConnection() throws Exception {
        lookup.addOrder(fixed.withRequesterKey(Optional.empty()).build());

        findTampering();

        assertEquals(ONE_CONNECTION, connections.getClosed());
    }

    @Test
    public void find_StoredOrder_ReturnsOpenedOrder() throws Exception {
        lookup.addOrder(fixed.build());

        assertEquals(TestOrders.FOLIO, reader.find(Folio.of(TestOrders.FOLIO)).get().getOrder().getFolio().getValue());
    }

    @Test
    public void find_UnknownFolio_ReturnsEmpty() throws Exception {
        assertEquals(Optional.empty(), reader.find(Folio.of(UNKNOWN_FOLIO)));
    }

    @Test
    public void find_AnyFolio_LooksUpThatFolio() throws Exception {
        reader.find(Folio.of(UNKNOWN_FOLIO));

        assertEquals(Collections.singletonList(UNKNOWN_FOLIO), lookup.getRequestedFolios());
    }

    @Test
    public void find_StoredOrderWithoutKey_ReportsTampering() throws Exception {
        lookup.addOrder(fixed.withRequesterKey(Optional.empty()).build());

        assertEquals(Optional.of(OrderTampering.REQUESTER_KEY_UNAVAILABLE), findTampering());
    }

    private static Optional<SQLException> attempt(ReaderCall call) throws Exception {
        Optional<SQLException> failure = Optional.empty();
        try {
            call.run();
        } catch (SQLException e) {
            failure = Optional.of(e);
        }

        return failure;
    }

    private Optional<OrderTampering> findTampering() throws Exception {
        Optional<OrderTampering> tampering = Optional.empty();
        try {
            reader.find(Folio.of(TestOrders.FOLIO));
        } catch (OrderTamperedException e) {
            tampering = Optional.of(e.getTampering());
        }

        return tampering;
    }

    @FunctionalInterface
    private interface ReaderCall {

        void run() throws SQLException, GeneralSecurityException, OrderTamperedException;
    }
}
