package mx.uv.fei.securevault.core.order;


import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.StringJoiner;

import mx.uv.fei.securevault.core.domain.SupportingDocument;


public final class SignedOrderContent {

    public static final String CONTEXT = "securevault-order-v1";
    public static final String SEPARATOR = "\n";
    private static final Base64.Encoder ENCODER = Base64.getEncoder();

    private SignedOrderContent() {
    }

    public static byte[] of(NewOrder order) {
        StringJoiner content = new StringJoiner(SEPARATOR);
        append(content, CONTEXT);
        append(content, order.getFolio().getValue());
        append(content, order.getAmount().getValue());
        append(content, order.getBeneficiary().getValue());
        append(content, order.getDescription().getValue());
        append(content, order.getCreatedAt().getValue());
        for (SupportingDocument document : order.getDocuments().asList()) {
            append(content, document.getName().getValue());
            append(content, document.getHash().getValue());
        }

        return content.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static void append(StringJoiner content, String element) {
        content.add(ENCODER.encodeToString(element.getBytes(StandardCharsets.UTF_8)));
    }
}
