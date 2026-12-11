package mx.uv.fei.securevault.proxy.config;


final class IntRange {

    private final int minimum;
    private final int maximum;
    private final int defaultValue;

    IntRange(int minimum, int maximum) {
        this(minimum, maximum, minimum);
    }

    IntRange(int minimum, int maximum, int defaultValue) {
        this.minimum = minimum;
        this.maximum = maximum;
        this.defaultValue = defaultValue;
    }

    boolean contains(int number) {
        return number >= minimum && number <= maximum;
    }

    int getDefaultValue() {
        return defaultValue;
    }
}
