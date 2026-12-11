package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;

import org.junit.jupiter.api.Test;


public class OrderSignatureTest {

    private static final byte SIGNATURE_BYTE = (byte) 0xFF;
    private static final byte CHANGED_BYTE = 0x00;
    private static final int FIRST_BYTE = 0;

    private static byte[] signatureOf(int length) {
        byte[] signature = new byte[length];
        Arrays.fill(signature, SIGNATURE_BYTE);

        return signature;
    }

    @Test
    public void of_MinimumLength_KeepsBytes() {
        assertArrayEquals(signatureOf(OrderSignature.MIN_BYTES),
                OrderSignature.of(signatureOf(OrderSignature.MIN_BYTES)).getBytes());
    }

    @Test
    public void of_MaximumLength_KeepsLength() {
        assertEquals(OrderSignature.MAX_BYTES,
                OrderSignature.of(signatureOf(OrderSignature.MAX_BYTES)).getBytes().length);
    }

    @Test
    public void of_BelowMinimum_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> OrderSignature.of(signatureOf(OrderSignature.MIN_BYTES - 1)));
    }

    @Test
    public void of_AboveMaximum_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> OrderSignature.of(signatureOf(OrderSignature.MAX_BYTES + 1)));
    }

    @Test
    public void of_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderSignature.of(null));
    }

    @Test
    public void of_InputChangedAfterwards_KeepsOriginal() {
        byte[] input = signatureOf(OrderSignature.MIN_BYTES);
        OrderSignature signature = OrderSignature.of(input);
        input[FIRST_BYTE] = CHANGED_BYTE;

        assertArrayEquals(signatureOf(OrderSignature.MIN_BYTES), signature.getBytes());
    }

    @Test
    public void getBytes_CopyChanged_KeepsOriginal() {
        OrderSignature signature = OrderSignature.of(signatureOf(OrderSignature.MIN_BYTES));
        signature.getBytes()[FIRST_BYTE] = CHANGED_BYTE;

        assertArrayEquals(signatureOf(OrderSignature.MIN_BYTES), signature.getBytes());
    }
}
