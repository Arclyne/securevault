package mx.uv.fei.securevault.core.network;


import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;

import mx.uv.fei.securevault.core.config.LineLimits;


public final class LineReader {

    private static final int END_OF_STREAM = -1;
    private static final int LINE_FEED = '\n';
    private static final int CARRIAGE_RETURN = '\r';
    private static final String LINE_TOO_LONG_MESSAGE = "Line exceeds ";
    private static final String BYTES_SUFFIX = " bytes";
    private static final String TRUNCATED_LINE_MESSAGE = "Connection closed in the middle of a line";
    private static final String INVALID_UTF8_MESSAGE = "Line is not valid UTF-8";

    private final InputStream input;
    private final LineLimits limits;
    private final LargeLinePermit largeLinePermit;

    public LineReader(InputStream input, LineLimits limits, LargeLinePermit largeLinePermit) {
        this.input = input;
        this.limits = limits;
        this.largeLinePermit = largeLinePermit;
    }

    public Optional<String> readLine() throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        int currentByte = input.read();
        boolean hasData = currentByte != END_OF_STREAM;
        while (currentByte != END_OF_STREAM && currentByte != LINE_FEED) {
            appendByte(buffer, currentByte);
            currentByte = input.read();
        }
        Optional<String> line = Optional.empty();
        if (hasData) {
            requireLineFeed(currentByte);
            line = Optional.of(decode(removeCarriageReturn(buffer.toByteArray())));
        }

        return line;
    }

    private void appendByte(ByteArrayOutputStream buffer, int currentByte) throws InvalidFrameException {
        if (buffer.size() >= limits.getMaxLineBytes()) {
            throw new InvalidFrameException(LINE_TOO_LONG_MESSAGE + limits.getMaxLineBytes() + BYTES_SUFFIX);
        }
        if (buffer.size() == limits.getLargeLineThresholdBytes()) {
            largeLinePermit.acquire();
        }
        buffer.write(currentByte);
    }

    private void requireLineFeed(int lastByte) throws InvalidFrameException {
        if (lastByte != LINE_FEED) {
            throw new InvalidFrameException(TRUNCATED_LINE_MESSAGE);
        }
    }

    private byte[] removeCarriageReturn(byte[] lineBytes) {
        byte[] result = lineBytes;
        int lastIndex = lineBytes.length - 1;
        if (lineBytes.length > 0 && lineBytes[lastIndex] == CARRIAGE_RETURN) {
            result = Arrays.copyOf(lineBytes, lastIndex);
        }

        return result;
    }

    private String decode(byte[] lineBytes) throws InvalidFrameException {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        String text;
        try {
            text = decoder.decode(ByteBuffer.wrap(lineBytes)).toString();
        } catch (CharacterCodingException e) {
            throw new InvalidFrameException(INVALID_UTF8_MESSAGE, e);
        }

        return text;
    }
}
