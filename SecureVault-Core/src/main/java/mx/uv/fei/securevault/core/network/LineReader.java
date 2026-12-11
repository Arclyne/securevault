package mx.uv.fei.securevault.core.network;


import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;


public final class LineReader {

    private static final int END_OF_STREAM = -1;
    private static final int LINE_FEED = '\n';
    private static final int CARRIAGE_RETURN = '\r';

    private final InputStream input;
    private final int maxLineBytes;

    public LineReader(InputStream input, int maxLineBytes) {
        this.input = input;
        this.maxLineBytes = maxLineBytes;
    }

    public String readLine() throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        int currentByte = input.read();
        boolean hasData = currentByte != END_OF_STREAM;
        while (currentByte != END_OF_STREAM && currentByte != LINE_FEED) {
            appendByte(buffer, currentByte);
            currentByte = input.read();
        }
        String line = null;
        if (hasData) {
            line = new String(removeCarriageReturn(buffer.toByteArray()), StandardCharsets.UTF_8);
        }

        return line;
    }

    private void appendByte(ByteArrayOutputStream buffer, int currentByte) throws FrameTooLargeException {
        if (buffer.size() >= maxLineBytes) {
            throw new FrameTooLargeException("La línea supera " + maxLineBytes + " bytes");
        }
        buffer.write(currentByte);
    }

    private byte[] removeCarriageReturn(byte[] lineBytes) {
        byte[] result = lineBytes;
        int lastIndex = lineBytes.length - 1;
        if (lineBytes.length > 0 && lineBytes[lastIndex] == CARRIAGE_RETURN) {
            result = new byte[lastIndex];
            System.arraycopy(lineBytes, 0, result, 0, lastIndex);
        }

        return result;
    }
}
