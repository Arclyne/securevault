package mx.uv.fei.securevault.core.network;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import mx.uv.fei.securevault.core.config.LineLimits;
import org.junit.jupiter.api.Test;


public class LineReaderTest {

    private static final int MAX_LINE_BYTES = 16;
    private static final int LARGE_LINE_THRESHOLD_BYTES = 8;
    private static final LineLimits LIMITS = new LineLimits(MAX_LINE_BYTES, LARGE_LINE_THRESHOLD_BYTES);
    private static final int NO_PERMITS = 0;
    private static final int ONE_PERMIT = 1;
    private static final long NO_WAIT_MILLIS = 1L;
    private static final String THRESHOLD_LINE = "01234567";
    private static final String LARGE_LINE = "012345678";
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
    public void readLine_LastLineWithoutLineFeed_ThrowsInvalidFrameException() {
        LineReader reader = readerFor(FIRST_LINE);

        assertThrows(InvalidFrameException.class, reader::readLine);
    }

    @Test
    public void readLine_InvalidUtf8_ThrowsInvalidFrameException() {
        LineReader reader = new LineReader(new ByteArrayInputStream(INVALID_UTF8_LINE), LIMITS, freePermit());

        assertThrows(InvalidFrameException.class, reader::readLine);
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
    public void readLine_LineOverLimit_ThrowsInvalidFrameException() {
        LineReader reader = readerFor(OVERSIZED_LINE + LINE_FEED);

        assertThrows(InvalidFrameException.class, reader::readLine);
    }

    @Test
    public void readLine_LineAtThreshold_ReadsWithoutPermit() throws IOException {
        LineReader reader = readerFor(THRESHOLD_LINE + LINE_FEED, busyPermit());

        String line = reader.readLine().get();

        assertEquals(THRESHOLD_LINE, line);
    }

    @Test
    public void readLine_LargeLineWithGateBusy_ThrowsLargeLineBusyException() {
        LineReader reader = readerFor(LARGE_LINE + LINE_FEED, busyPermit());

        assertThrows(LargeLineBusyException.class, reader::readLine);
    }

    @Test
    public void readLine_LargeLineWithGateFree_ReturnsContent() throws IOException {
        LineReader reader = readerFor(LARGE_LINE + LINE_FEED);

        String line = reader.readLine().get();

        assertEquals(LARGE_LINE, line);
    }

    private LineReader readerFor(String content) {
        return readerFor(content, freePermit());
    }

    private LineReader readerFor(String content, LargeLinePermit permit) {
        ByteArrayInputStream input = new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8));

        return new LineReader(input, LIMITS, permit);
    }

    private LargeLinePermit freePermit() {
        return new LargeLineGate(ONE_PERMIT, NO_WAIT_MILLIS).newPermit();
    }

    private LargeLinePermit busyPermit() {
        return new LargeLineGate(NO_PERMITS, NO_WAIT_MILLIS).newPermit();
    }
}
