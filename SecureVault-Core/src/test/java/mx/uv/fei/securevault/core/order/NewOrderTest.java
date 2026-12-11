package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Collections;

import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Beneficiary;
import mx.uv.fei.securevault.core.domain.Description;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import org.junit.jupiter.api.Test;


public class NewOrderTest {

    private final Folio folio = Folio.of(TestOrders.FOLIO);
    private final Amount amount = Amount.of(TestOrders.AMOUNT);
    private final Beneficiary beneficiary = Beneficiary.of(TestOrders.BENEFICIARY);
    private final Description description = Description.of(TestOrders.DESCRIPTION);
    private final OrderTimestamp createdAt = OrderTimestamp.of(TestOrders.CREATED_AT);
    private final SupportingDocuments documents =
            SupportingDocuments.of(Collections.singletonList(TestDocuments.pdf()));

    @Test
    public void new_MissingFolio_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> new NewOrder(null, amount, beneficiary, description, createdAt, documents));
    }

    @Test
    public void new_MissingAmount_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> new NewOrder(folio, null, beneficiary, description, createdAt, documents));
    }

    @Test
    public void new_MissingBeneficiary_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> new NewOrder(folio, amount, null, description, createdAt, documents));
    }

    @Test
    public void new_MissingDescription_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> new NewOrder(folio, amount, beneficiary, null, createdAt, documents));
    }

    @Test
    public void new_MissingCreatedAt_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> new NewOrder(folio, amount, beneficiary, description, null, documents));
    }

    @Test
    public void new_MissingDocuments_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> new NewOrder(folio, amount, beneficiary, description, createdAt, null));
    }
}
