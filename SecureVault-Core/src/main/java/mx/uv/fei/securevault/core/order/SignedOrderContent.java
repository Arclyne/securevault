package mx.uv.fei.securevault.core.order;


import java.nio.charset.StandardCharsets;
import java.util.StringJoiner;

import mx.uv.fei.securevault.core.domain.SupportingDocument;


public final class SignedOrderContent {

    public static final String SEPARATOR = "|";

    private SignedOrderContent() {
    }

    public static byte[] of(NewOrder order) {
        return textOf(order).getBytes(StandardCharsets.UTF_8);
    }

    static String textOf(NewOrder order) {
        StringJoiner content = new StringJoiner(SEPARATOR);
        content.add(order.getFolio().getValue());
        content.add(order.getAmount().getValue());
        content.add(order.getBeneficiary().getValue());
        content.add(order.getDescription().getValue());
        for (SupportingDocument document : order.getDocuments().asList()) {
            content.add(document.getHash().getValue());
        }

        return content.toString();
    }
}
