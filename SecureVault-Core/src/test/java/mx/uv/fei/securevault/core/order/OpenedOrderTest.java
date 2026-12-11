package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.Username;
import org.junit.jupiter.api.Test;


public class OpenedOrderTest {

    private static final int FIRST_BYTE = 0;
    private static final int LAST_BIT = 1;

    @Test
    public void constructor_KeyChangedAfterwards_KeepsOriginalKey() throws Exception {
        byte[] key = TestOrders.certificateKey().getEncoded();
        OpenedOrder opened = openedWith(key);

        key[FIRST_BYTE] ^= LAST_BIT;

        assertArrayEquals(TestOrders.certificateKey().getEncoded(), opened.getRequesterKey());
    }

    @Test
    public void getRequesterKey_ReturnedKeyChanged_KeepsOriginalKey() throws Exception {
        OpenedOrder opened = openedWith(TestOrders.certificateKey().getEncoded());

        opened.getRequesterKey()[FIRST_BYTE] ^= LAST_BIT;

        assertArrayEquals(TestOrders.certificateKey().getEncoded(), opened.getRequesterKey());
    }

    private static OpenedOrder openedWith(byte[] key) {
        SignedOrder signed = TestOrders.fixedVector();

        return new OpenedOrder(signed.getOrder(), Username.of(TestOrders.REQUESTER), OrderStatus.PENDING,
                signed.getSignature(), key);
    }
}
