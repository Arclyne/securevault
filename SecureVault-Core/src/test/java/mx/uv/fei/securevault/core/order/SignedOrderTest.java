package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import org.junit.jupiter.api.Test;


public class SignedOrderTest {

    private final NewOrder order = TestOrders.withDocuments(TestDocuments.pdf());
    private final OrderSignature signature = TestOrders.fixedSignature();

    @Test
    public void new_MissingOrder_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> new SignedOrder(null, signature));
    }

    @Test
    public void new_MissingSignature_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> new SignedOrder(order, null));
    }

    @Test
    public void getOrder_BothParts_ReturnsOrder() {
        assertSame(order, new SignedOrder(order, signature).getOrder());
    }

    @Test
    public void getSignature_BothParts_ReturnsSignature() {
        assertSame(signature, new SignedOrder(order, signature).getSignature());
    }
}
