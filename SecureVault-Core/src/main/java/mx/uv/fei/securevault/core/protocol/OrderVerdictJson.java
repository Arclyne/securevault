package mx.uv.fei.securevault.core.protocol;


import java.util.List;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.order.OrderVerdict;


final class OrderVerdictJson {

    static final String ID_FIELD = "id";
    static final String VERDICT_FIELD = "verdict";
    static final String REASON_FIELD = "reason";
    static final String CORRECT_VERDICT = "CORRECTA";
    static final String CORRUPT_VERDICT = "CORRUPTA";

    private OrderVerdictJson() {
    }

    static JsonArray toJson(List<OrderVerdict> verdicts) {
        JsonArray array = new JsonArray();
        for (OrderVerdict verdict : verdicts) {
            array.add(toJson(verdict));
        }

        return array;
    }

    private static JsonObject toJson(OrderVerdict verdict) {
        JsonObject order = new JsonObject();
        order.addProperty(ID_FIELD, verdict.getOrderId());
        order.addProperty(CreateOrderParser.FOLIO_FIELD, verdict.getFolio().orElse(null));
        order.addProperty(VERDICT_FIELD, verdict.isCorrect() ? CORRECT_VERDICT : CORRUPT_VERDICT);
        order.addProperty(REASON_FIELD, verdict.getTampering().map(Enum::name).orElse(null));

        return order;
    }
}
