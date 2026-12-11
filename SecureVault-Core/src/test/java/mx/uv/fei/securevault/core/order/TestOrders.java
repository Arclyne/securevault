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
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.SupportingDocument;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;
import mx.uv.fei.securevault.core.domain.TestDocuments;


public final class TestOrders {

    public static final String FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    public static final String AMOUNT = "1500";
    public static final String BENEFICIARY = "Jos\u00e9 P\u00e9rez";
    public static final String DESCRIPTION = "Pago de factura 12\nmarzo";
    public static final String CREATED_AT = "2026-12-11T17:00:00.000Z";
    public static final String FIXED_SIGNATURE =
            "gDYvFO5A2qMDKrmkYVWoyNdWpYFWP6TFnxiNv5w2i2aYnMUahjLyQmRcX7f/TMHlnXw7C1H7fi2Xr/a36G70vU"
            + "Qfw2MgyMxoMmiSCo8SM8d6FeWTd1VHAVXQJg2UYBif4OqC6qnGk+kvAplYFTq/hkAVF0k4c4E/wPX5gwdV7FQ0"
            + "2RZJlnbTeQmo6PhLmPi/cZpeWe8wzsa3EuycNBJGk37XiFxxA3wpippey+Qk/DtPpDHCG9Hblt1sZ45ecVDhc2"
            + "G+ARB6BWdDzE3yACWQBJx3VtOwx9N1MCI7rAiC/QhVeOpGjJnpakGtXFPJB+wuPJHUv0WqzSyyULABovyxqw==";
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

    public static PublicKey certificateKey() throws IOException, GeneralSecurityException {
        PublicKey key;
        try (InputStream input = TestOrders.class.getResourceAsStream(CERTIFICATE_RESOURCE)) {
            key = CertificateFactory.getInstance(CERTIFICATE_TYPE).generateCertificate(input).getPublicKey();
        }

        return key;
    }
}
