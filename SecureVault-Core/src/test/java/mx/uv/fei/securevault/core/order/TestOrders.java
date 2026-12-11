package mx.uv.fei.securevault.core.order;


import java.util.Arrays;

import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Beneficiary;
import mx.uv.fei.securevault.core.domain.Description;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.SupportingDocument;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;


public final class TestOrders {

    public static final String FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    public static final String AMOUNT = "1500";
    public static final String BENEFICIARY = "Jos\u00e9 P\u00e9rez";
    public static final String DESCRIPTION = "Pago de factura 12\nmarzo";
    public static final String CREATED_AT = "2026-12-11T17:00:00.000Z";

    private TestOrders() {
    }

    public static NewOrder withDocuments(SupportingDocument... documents) {
        return new NewOrder(Folio.of(FOLIO), Amount.of(AMOUNT), Beneficiary.of(BENEFICIARY),
                Description.of(DESCRIPTION), OrderTimestamp.of(CREATED_AT),
                SupportingDocuments.of(Arrays.asList(documents)));
    }
}
