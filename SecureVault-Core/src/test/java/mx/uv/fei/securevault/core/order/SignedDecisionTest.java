package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertThrows;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Folio;
import org.junit.jupiter.api.Test;


public class SignedDecisionTest {

    private static final Folio FOLIO = Folio.of(TestOrders.FOLIO);

    @Test
    public void constructor_NullFolio_Throws() {
        DecisionTerms terms = TestDecisions.terms(Decision.APPROVE);

        assertThrows(IllegalArgumentException.class,
                () -> new SignedDecision(null, terms, TestOrders.fixedSignature()));
    }

    @Test
    public void constructor_NullTerms_Throws() {
        assertThrows(IllegalArgumentException.class,
                () -> new SignedDecision(FOLIO, null, TestOrders.fixedSignature()));
    }

    @Test
    public void constructor_NullSignature_Throws() {
        DecisionTerms terms = TestDecisions.terms(Decision.APPROVE);

        assertThrows(IllegalArgumentException.class, () -> new SignedDecision(FOLIO, terms, null));
    }
}
