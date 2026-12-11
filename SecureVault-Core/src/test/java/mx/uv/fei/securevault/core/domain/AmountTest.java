package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class AmountTest {

    @Test
    public void of_WholeNumber_AddsTwoDecimals() {
        assertEquals("1500.00", Amount.of("1500").getValue());
    }

    @Test
    public void of_OneDecimal_PadsToTwoDecimals() {
        assertEquals("12.50", Amount.of("12.5").getValue());
    }

    @Test
    public void of_TwoDecimals_KeepsValue() {
        assertEquals("12.34", Amount.of("12.34").getValue());
    }

    @Test
    public void of_LeadingZeros_DropsThem() {
        assertEquals("12.30", Amount.of("0012.30").getValue());
    }

    @Test
    public void of_LargestAmount_KeepsValue() {
        assertEquals("99999999.99", Amount.of("99999999.99").getValue());
    }

    @Test
    public void of_SmallestAmount_KeepsValue() {
        assertEquals("0.01", Amount.of("0.01").getValue());
    }

    @Test
    public void of_Zero_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("0.00"));
    }

    @Test
    public void of_NineIntegerDigits_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("123456789"));
    }

    @Test
    public void of_ThreeDecimals_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("1.234"));
    }

    @Test
    public void of_Negative_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("-5"));
    }

    @Test
    public void of_PlusSign_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("+5"));
    }

    @Test
    public void of_TrailingDot_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("12."));
    }

    @Test
    public void of_LeadingDot_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of(".5"));
    }

    @Test
    public void of_Exponent_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("1E3"));
    }

    @Test
    public void of_ThousandsSeparator_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("1,500"));
    }

    @Test
    public void of_ArabicIndicDigits_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("\u0661\u0662"));
    }

    @Test
    public void of_LeadingSpace_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of(" 12"));
    }

    @Test
    public void of_TrailingNewline_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("12\n"));
    }

    @Test
    public void of_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of(null));
    }
}
