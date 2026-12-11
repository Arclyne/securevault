package mx.uv.fei.securevault.core.order;


import java.nio.charset.StandardCharsets;

import mx.uv.fei.securevault.core.domain.Decision;


public final class SignedDecisionContent {

    private SignedDecisionContent() {
    }

    public static byte[] of(NewOrder order, Decision decision) {
        String text = SignedOrderContent.textOf(order) + SignedOrderContent.SEPARATOR + decision.getProtocolValue();

        return text.getBytes(StandardCharsets.UTF_8);
    }
}
