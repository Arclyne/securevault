package mx.uv.fei.securevault.core.config;


public final class LineLimits {

    private final int maxLineBytes;
    private final int largeLineThresholdBytes;

    public LineLimits(int maxLineBytes, int largeLineThresholdBytes) {
        this.maxLineBytes = maxLineBytes;
        this.largeLineThresholdBytes = largeLineThresholdBytes;
    }

    public int getMaxLineBytes() {
        return maxLineBytes;
    }

    public int getLargeLineThresholdBytes() {
        return largeLineThresholdBytes;
    }
}
