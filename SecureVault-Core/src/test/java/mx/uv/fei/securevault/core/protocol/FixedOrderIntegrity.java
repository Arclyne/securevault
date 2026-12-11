package mx.uv.fei.securevault.core.protocol;


import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import mx.uv.fei.securevault.core.order.OrderIntegrity;
import mx.uv.fei.securevault.core.order.OrderVerdict;


final class FixedOrderIntegrity implements OrderIntegrity {

    private static final String UNAVAILABLE_MESSAGE = "Orders unavailable";

    private final List<OrderVerdict> verdicts = new ArrayList<>();
    private boolean unavailable;

    void add(OrderVerdict verdict) {
        verdicts.add(verdict);
    }

    void breakStorage() {
        unavailable = true;
    }

    @Override
    public List<OrderVerdict> verifyAll() throws SQLException {
        if (unavailable) {
            throw new SQLException(UNAVAILABLE_MESSAGE);
        }

        return new ArrayList<>(verdicts);
    }
}
