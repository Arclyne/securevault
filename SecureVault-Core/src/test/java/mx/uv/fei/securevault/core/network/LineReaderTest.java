package mx.uv.fei.securevault.core.network;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;


public class LineReaderTest {

    private static final int MAX_LINE_BYTES = 16;
    private static final String FIRST_LINE = "{\"a\":1}";
    private static final String SECOND_LINE = "{\"b\":2}";
    private static final String LINE_FEED = "\n";
    private static final String CARRIAGE_RETURN = "\r";
    private static final String EMPTY = "";
    private static final String OVERSIZED_LINE = "01234567890123456789";
    private static final String ACCENTED_LINE = "órdenes";
    private static final byte[] INVALID_UTF8_LINE = {(byte) 0xC3, (byte) 0x28, (byte) '\n'};

    @Test
    public void readLine_SingleLine_ReturnsContent() throws IOException {
        LineReader reader = readerFor(FIRST_LINE + LINE_FEED);

        String line = reader.readLine().get();

        assertEquals(FIRST_LINE, line);
    }

    @Test
    public void readLine_CrLfEnding_RemovesCarriageReturn() throws IOException {
        LineReader reader = readerFor(FIRST_LINE + CARRIAGE_RETURN + LINE_FEED);

        String line = reader.readLine().get();

        assertEquals(FIRST_LINE, line);
    }

    @Test
    public void readLine_LastLineWithoutLineFeed_ThrowsMalformedFrameException() {
        LineReader reader = readerFor(FIRST_LINE);

        assertThrows(MalformedFrameException.class, reader::readLine);
    }

    @Test
    public void readLine_InvalidUtf8_ThrowsMalformedFrameException() {
        LineReader reader = new LineReader(new ByteArrayInputStream(INVALID_UTF8_LINE), MAX_LINE_BYTES);

        assertThrows(MalformedFrameException.class, reader::readLine);
    }

    @Test
    public void readLine_SecondCall_ReturnsSecondLine() throws IOException {
        LineReader reader = readerFor(FIRST_LINE + LINE_FEED + SECOND_LINE + LINE_FEED);
        reader.readLine();

        String line = reader.readLine().get();

        assertEquals(SECOND_LINE, line);
    }

    @Test
    public void readLine_EmptyStream_ReturnsEmpty() throws IOException {
        LineReader reader = readerFor(EMPTY);

        boolean hasLine = reader.readLine().isPresent();

        assertFalse(hasLine);
    }

    @Test
    public void readLine_Utf8Content_DecodesAccents() throws IOException {
        LineReader reader = readerFor(ACCENTED_LINE + LINE_FEED);

        String line = reader.readLine().get();

        assertEquals(ACCENTED_LINE, line);
    }

    @Test
    public void readLine_LineOverLimit_ThrowsFrameTooLargeException() {
        LineReader reader = readerFor(OVERSIZED_LINE + LINE_FEED);

        assertThrows(FrameTooLargeException.class, reader::readLine);
    }

    private LineReader readerFor(String content) {
        ByteArrayInputStream input = new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8));

        return new LineReader(input, MAX_LINE_BYTES);
    }
}
