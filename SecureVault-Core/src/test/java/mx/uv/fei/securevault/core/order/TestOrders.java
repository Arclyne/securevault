package mx.uv.fei.securevault.core.order;


import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.util.Arrays;
import java.util.Base64;

import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Beneficiary;
import mx.uv.fei.securevault.core.domain.Description;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.SupportingDocument;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.domain.Username;


public final class TestOrders {

    public static final String FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    public static final String AMOUNT = "1500";
    public static final String BENEFICIARY = "Jos\u00e9 P\u00e9rez";
    public static final String DESCRIPTION = "Pago de factura 12\nmarzo";
    public static final String CREATED_AT = "2026-12-11T17:00:00.000Z";
    public static final String REQUESTER = "operador1";
    public static final String FIXED_SIGNATURE =
            "t0e5As10kigKsrbr9maK0x/WCXItHJeRwkTRkiloMa5xCU4/8jGnogltug4LXtZR2boI7O+G8jBCQcnQ80VXyz"
            + "0+KiT17vFfi5rLQKHE71yZ71f4teV9J+4FR1veXsWn5MG8IXb56UE7zuLZWSID42Sgm3pP6YEPKpWquR88suX3"
            + "4AAcu4vBamEnepcRup1lhZ3S6s5oxH9tnmQTnF01huqIYoy3H9vUBSzCEpu2B+FUEKAKO8vLpyXZxiXRd4gdoQ"
            + "CZZ+3ZcDbig7V5c77S+6pVCUTZWSQWNIepSD8vOHG6/YVXZo1Y07psNOk7xFIhXuJD10CSdFN8YE4azJh/xa8/"
            + "kGw0iApqkePE53KBP5r4vjcqa2T7Q19wIM9wT1h3aaShftT8sfFPJbpzVZ9HJSEYzamVH9O+poru37Zkp5f3kN"
            + "4jo8FOBSBQXsCbR9PfVS4A+Bf35lR9F0u4iwQqdbppA8Ck0bOh6vuunE4Dnhk+PxWIIykN9DQyLytcROnV";
    private static final String CERTIFICATE_RESOURCE = "/certificates/operador1.cer";
    private static final String CERTIFICATE_TYPE = "X.509";

    private TestOrders() {
    }

    public static NewOrder withDocuments(SupportingDocument... documents) {
        return withFolio(FOLIO, documents);
    }

    public static NewOrder withFolio(String folio, SupportingDocument... documents) {
        return new NewOrder(Folio.of(folio), Amount.of(AMOUNT), Beneficiary.of(BENEFICIARY),
                Description.of(DESCRIPTION), OrderTimestamp.of(CREATED_AT),
                SupportingDocuments.of(Arrays.asList(documents)));
    }

    public static SignedOrder fixedVector() {
        return new SignedOrder(withDocuments(TestDocuments.pdf()), fixedSignature());
    }

    public static OrderSignature fixedSignature() {
        return OrderSignature.of(Base64.getDecoder().decode(FIXED_SIGNATURE));
    }

    public static OpenedOrder opened() throws IOException, GeneralSecurityException {
        SignedOrder signed = fixedVector();

        return new OpenedOrder(signed.getOrder(), Username.of(REQUESTER), OrderStatus.PENDING, signed.getSignature(),
                certificateKey().getEncoded());
    }

    public static OrderSummary summary(String folio) {
        return new OrderSummary(Folio.of(folio), Username.of(REQUESTER), Amount.of(AMOUNT),
                OrderTimestamp.of(CREATED_AT));
    }

    public static PublicKey certificateKey() throws IOException, GeneralSecurityException {
        PublicKey key;
        try (InputStream input = TestOrders.class.getResourceAsStream(CERTIFICATE_RESOURCE)) {
            key = CertificateFactory.getInstance(CERTIFICATE_TYPE).generateCertificate(input).getPublicKey();
        }

        return key;
    }
}
