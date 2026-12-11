package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class DocumentIndexTest {

    private static final int ZERO = 0;
    private static final int FIRST = 1;
    private static final int SECOND = 2;
    private static final int THIRD = 3;
    private static final int FOURTH = 4;
    private static final int NEGATIVE = -1;

    @Test
    public void of_First_KeepsValue() {
        assertEquals(FIRST, DocumentIndex.of(FIRST).getValue());
    }

    @Test
    public void of_Third_KeepsValue() {
        assertEquals(THIRD, DocumentIndex.of(THIRD).getValue());
    }

    @Test
    public void of_Zero_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentIndex.of(ZERO));
    }

    @Test
    public void of_Fourth_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentIndex.of(FOURTH));
    }

    @Test
    public void of_Negative_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentIndex.of(NEGATIVE));
    }

    @Test
    public void equals_SameValue_ReturnsTrue() {
        assertEquals(DocumentIndex.of(SECOND), DocumentIndex.of(SECOND));
    }

    @Test
    public void equals_OtherValue_ReturnsFalse() {
        assertNotEquals(DocumentIndex.of(FIRST), DocumentIndex.of(SECOND));
    }

    @Test
    public void equals_Null_ReturnsFalse() {
        assertFalse(DocumentIndex.of(SECOND).equals(null));
    }

    @Test
    public void equals_OtherType_ReturnsFalse() {
        assertFalse(DocumentIndex.of(SECOND).equals(SECOND));
    }

    @Test
    public void hashCode_SameValue_IsEqual() {
        assertEquals(DocumentIndex.of(SECOND).hashCode(), DocumentIndex.of(SECOND).hashCode());
    }

    @Test
    public void hashCode_OtherValue_Differs() {
        assertNotEquals(DocumentIndex.of(FIRST).hashCode(), DocumentIndex.of(SECOND).hashCode());
    }

    @Test
    public void toString_Second_IsDigit() {
        assertEquals(String.valueOf(SECOND), DocumentIndex.of(SECOND).toString());
    }
}
