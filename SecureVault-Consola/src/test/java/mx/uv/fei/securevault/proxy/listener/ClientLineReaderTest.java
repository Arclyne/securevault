package mx.uv.fei.securevault.proxy.listener;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;

import org.junit.jupiter.api.Test;


class ClientLineReaderTest {

    private static final int MAX_LINE_BYTES = 16;
    private static final int LARGE_MAX_LINE_BYTES = ClientLineReader.LARGE_LINE_THRESHOLD_BYTES * 2;
    private static final String LINE = "{\"iv\":\"abc\"}";
    private static final byte INVALID_UTF8_BYTE = (byte) 0xC3;
    private static final byte LETTER = 'a';
    private static final long NO_WAIT_MILLIS = 0L;
    private static final int NO_PERMITS = 0;
    private static final int ONE_PERMIT = 1;
    private static final String CLIENT_IP = "192.168.1.40";
    private static final String LINE_END = "\n";
    private static final String CRLF = "\r\n";

    @Test
    void readLine_CompleteLine_ReturnsText() throws IOException {
        Optional<String> line = reader(LINE + LINE_END, MAX_LINE_BYTES).readLine();

        assertEquals(LINE, line.get());
    }

    @Test
    void readLine_CarriageReturnLineFeed_RemovesCarriageReturn() throws IOException {
        Optional<String> line = reader(LINE + CRLF, MAX_LINE_BYTES).readLine();

        assertEquals(LINE, line.get());
    }

    @Test
    void readLine_EmptyStream_ReturnsEmpty() throws IOException {
        Optional<String> line = reader("", MAX_LINE_BYTES).readLine();

        assertFalse(line.isPresent());
    }

    @Test
    void readLine_LineAboveLimit_ThrowsLineTooLongException() {
        ClientLineReader reader = reader(LINE + LINE + LINE_END, MAX_LINE_BYTES);

        assertThrows(LineTooLongException.class, reader::readLine);
    }

    @Test
    void readLine_MissingLineFeed_ThrowsInvalidLineException() {
        ClientLineReader reader = reader(LINE, MAX_LINE_BYTES);

        assertThrows(InvalidLineException.class, reader::readLine);
    }

    @Test
    void readLine_InvalidUtf8_ThrowsInvalidLineException() {
        byte[] bytes = {INVALID_UTF8_BYTE, '\n'};
        ClientLineReader reader = new ClientLineReader(new ByteArrayInputStream(bytes), MAX_LINE_BYTES,
                permit(ONE_PERMIT));

        assertThrows(InvalidLineException.class, reader::readLine);
    }

    @Test
    void readLine_LargeLineWithoutPermit_ThrowsLargeLineBusyException() {
        ClientLineReader reader = new ClientLineReader(new ByteArrayInputStream(largeLine()), LARGE_MAX_LINE_BYTES,
                permit(NO_PERMITS));

        assertThrows(LargeLineBusyException.class, reader::readLine);
    }

    @Test
    void readLine_LargeLineWithPermit_ReturnsFullLine() throws IOException {
        ClientLineReader reader = new ClientLineReader(new ByteArrayInputStream(largeLine()), LARGE_MAX_LINE_BYTES,
                permit(ONE_PERMIT));

        Optional<String> line = reader.readLine();

        assertEquals(ClientLineReader.LARGE_LINE_THRESHOLD_BYTES + 1, line.get().length());
    }

    private static ClientLineReader reader(String text, int maxLineBytes) {
        return new ClientLineReader(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), maxLineBytes,
                permit(ONE_PERMIT));
    }

    private static LargeLinePermit permit(int permits) {
        return new LargeLineGate(permits, NO_WAIT_MILLIS).newPermit(CLIENT_IP);
    }

    private static byte[] largeLine() {
        byte[] bytes = new byte[ClientLineReader.LARGE_LINE_THRESHOLD_BYTES + 2];
        Arrays.fill(bytes, LETTER);
        bytes[bytes.length - 1] = '\n';

        return bytes;
    }
}
