package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.time.Instant;
import java.util.Collections;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestRsaKeys;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class OrderInsertionTest {

    private static final Instant ISSUED_AT = Instant.parse("2026-12-11T16:58:00Z");
    private static final String OTHER_FOLIO = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
    private static final boolean ACTIVE = true;
    private static final boolean INACTIVE = false;
    private static final boolean REVOKED = true;
    private static final boolean NOT_REVOKED = false;
    private static final int WEAK_KEY_BITS = 1024;
    private static final byte[] MALFORMED_KEY = {0x30, 0x03, 0x02, 0x01, 0x00};
    private static final int ONE_ORDER = 1;
    private static final Connection NO_CONNECTION = null;

    private final SessionClaims session = TestSessions.operatorClaims(ISSUED_AT);
    private final String sessionUser = session.getUsername().getValue();
    private final OrderSealer sealer = new OrderSealer(new FieldCipher(TestSecretKeys.dataKey()));
    private byte[] certificateKey;

    @BeforeEach
    public void readCertificateKey() throws Exception {
        certificateKey = TestOrders.certificateKey().getEncoded();
    }

    @Test
    public void writeTo_FixedVectorWithOwnKey_InsertsOrder() throws Exception {
        InMemoryOrderStore store = new InMemoryOrderStore(accountWithKey(certificateKey));
        insertionOf(TestOrders.fixedVector(), store).writeTo(NO_CONNECTION);

        assertEquals(ONE_ORDER, store.getOrders().size());
    }

    @Test
    public void writeTo_FixedVectorWithOwnKey_UsesSessionUserId() throws Exception {
        InMemoryOrderStore store = new InMemoryOrderStore(accountWithKey(certificateKey));
        insertionOf(TestOrders.fixedVector(), store).writeTo(NO_CONNECTION);

        assertEquals(Collections.singletonList(session.getUserId()), store.getRequesterIds());
    }

    @Test
    public void writeTo_SignatureOfOtherFolio_RefusesSignature() throws Exception {
        assertEquals(Optional.of(OrderRefusal.INVALID_SIGNATURE),
                refusalOf(forgedOrder(), accountWithKey(certificateKey)));
    }

    @Test
    public void writeTo_SignatureOfOtherFolio_InsertsNothing() throws Exception {
        InMemoryOrderStore store = new InMemoryOrderStore(accountWithKey(certificateKey));
        attempt(insertionOf(forgedOrder(), store));

        assertEquals(Collections.emptyList(), store.getOrders());
    }

    @Test
    public void writeTo_KeyOfOtherUser_RefusesSignature() throws Exception {
        byte[] otherKey = TestRsaKeys.other().getPublic().getEncoded();

        assertEquals(Optional.of(OrderRefusal.INVALID_SIGNATURE),
                refusalOf(TestOrders.fixedVector(), accountWithKey(otherKey)));
    }

    @Test
    public void writeTo_RevokedSession_RefusesRevokedSession() throws Exception {
        Optional<RequesterAccount> account = Optional.of(new RequesterAccount(sessionUser, Role.OPERATOR, ACTIVE,
                REVOKED, Optional.of(certificateKey)));

        assertEquals(Optional.of(OrderRefusal.SESSION_REVOKED), refusalOf(TestOrders.fixedVector(), account));
    }

    @Test
    public void writeTo_InactiveAccount_RefusesChangedAccount() throws Exception {
        Optional<RequesterAccount> account = Optional.of(new RequesterAccount(sessionUser, Role.OPERATOR, INACTIVE,
                NOT_REVOKED, Optional.of(certificateKey)));

        assertEquals(Optional.of(OrderRefusal.ACCOUNT_CHANGED), refusalOf(TestOrders.fixedVector(), account));
    }

    @Test
    public void writeTo_OtherRole_RefusesChangedAccount() throws Exception {
        Optional<RequesterAccount> account = Optional.of(new RequesterAccount(sessionUser, Role.AUTHORIZER, ACTIVE,
                NOT_REVOKED, Optional.of(certificateKey)));

        assertEquals(Optional.of(OrderRefusal.ACCOUNT_CHANGED), refusalOf(TestOrders.fixedVector(), account));
    }

    @Test
    public void writeTo_UnknownAccount_RefusesChangedAccount() throws Exception {
        assertEquals(Optional.of(OrderRefusal.ACCOUNT_CHANGED), refusalOf(TestOrders.fixedVector(), Optional.empty()));
    }

    @Test
    public void writeTo_NoStoredKey_RefusesUnavailableKey() throws Exception {
        Optional<RequesterAccount> account = Optional.of(new RequesterAccount(sessionUser, Role.OPERATOR, ACTIVE,
                NOT_REVOKED, Optional.empty()));

        assertEquals(Optional.of(OrderRefusal.PUBLIC_KEY_UNAVAILABLE), refusalOf(TestOrders.fixedVector(), account));
    }

    @Test
    public void writeTo_MalformedKey_RefusesUnavailableKey() throws Exception {
        assertEquals(Optional.of(OrderRefusal.PUBLIC_KEY_UNAVAILABLE),
                refusalOf(TestOrders.fixedVector(), accountWithKey(MALFORMED_KEY)));
    }

    @Test
    public void writeTo_WeakKey_RefusesUnavailableKey() throws Exception {
        byte[] weakKey = TestRsaKeys.encodedKeyWithBits(WEAK_KEY_BITS);

        assertEquals(Optional.of(OrderRefusal.PUBLIC_KEY_UNAVAILABLE),
                refusalOf(TestOrders.fixedVector(), accountWithKey(weakKey)));
    }

    private Optional<RequesterAccount> accountWithKey(byte[] key) {
        return Optional.of(new RequesterAccount(sessionUser, Role.OPERATOR, ACTIVE, NOT_REVOKED, Optional.of(key)));
    }

    private OrderInsertion insertionOf(SignedOrder order, OrderStore store) throws GeneralSecurityException {
        return new OrderInsertion(session, sealer.seal(order), store, new SignatureVerifier());
    }

    private Optional<OrderRefusal> refusalOf(SignedOrder order, Optional<RequesterAccount> account)
            throws Exception {
        return attempt(insertionOf(order, new InMemoryOrderStore(account)));
    }

    private static Optional<OrderRefusal> attempt(OrderInsertion insertion) throws Exception {
        Optional<OrderRefusal> refusal = Optional.empty();
        try {
            insertion.writeTo(NO_CONNECTION);
        } catch (OrderRefusedException e) {
            refusal = Optional.of(e.getRefusal());
        }

        return refusal;
    }

    private static SignedOrder forgedOrder() {
        return new SignedOrder(TestOrders.withFolio(OTHER_FOLIO, TestDocuments.pdf()), TestOrders.fixedSignature());
    }
}
