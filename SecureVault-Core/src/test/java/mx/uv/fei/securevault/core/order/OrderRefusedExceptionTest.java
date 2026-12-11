package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;


public class OrderRefusedExceptionTest {

    @Test
    public void getRefusal_Duplicate_ReturnsDuplicate() {
        OrderRefusedException refused = new OrderRefusedException(OrderRefusal.DUPLICATE_FOLIO);

        assertEquals(OrderRefusal.DUPLICATE_FOLIO, refused.getRefusal());
    }

    @Test
    public void getCause_WithCause_KeepsCause() {
        SQLException cause = new SQLException();

        assertSame(cause, new OrderRefusedException(OrderRefusal.DUPLICATE_FOLIO, cause).getCause());
    }
}
