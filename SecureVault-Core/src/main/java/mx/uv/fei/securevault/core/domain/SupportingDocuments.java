package mx.uv.fei.securevault.core.domain;


import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;


public final class SupportingDocuments {

    public static final int MAX_TOTAL_BYTES = SupportingDocument.MAX_CONTENT_BYTES;
    private static final String INVALID_COUNT_MESSAGE = "An order carries between " + DocumentIndex.FIRST + " and "
            + DocumentIndex.MAX_DOCUMENTS + " supporting documents";
    private static final String MISSING_DOCUMENT_MESSAGE = "Supporting documents cannot contain empty entries";
    private static final String TOO_LARGE_MESSAGE = "Supporting documents exceed the size allowed per order";
    private static final String REPEATED_NAME_MESSAGE = "Supporting documents must have different names";

    private final List<SupportingDocument> documents;

    private SupportingDocuments(List<SupportingDocument> documents) {
        this.documents = Collections.unmodifiableList(documents);
    }

    public static SupportingDocuments of(List<SupportingDocument> documents) {
        if (documents == null) {
            throw new IllegalArgumentException(INVALID_COUNT_MESSAGE);
        }
        List<SupportingDocument> copy = new ArrayList<>(documents);
        if (copy.size() < DocumentIndex.FIRST || copy.size() > DocumentIndex.MAX_DOCUMENTS) {
            throw new IllegalArgumentException(INVALID_COUNT_MESSAGE);
        }
        if (copy.contains(null)) {
            throw new IllegalArgumentException(MISSING_DOCUMENT_MESSAGE);
        }
        if (totalBytesOf(copy) > MAX_TOTAL_BYTES) {
            throw new IllegalArgumentException(TOO_LARGE_MESSAGE);
        }
        if (hasRepeatedNames(copy)) {
            throw new IllegalArgumentException(REPEATED_NAME_MESSAGE);
        }

        return new SupportingDocuments(copy);
    }

    private static long totalBytesOf(List<SupportingDocument> documents) {
        long total = 0;
        for (SupportingDocument document : documents) {
            total += document.getSize();
        }

        return total;
    }

    private static boolean hasRepeatedNames(List<SupportingDocument> documents) {
        Set<String> names = new HashSet<>();
        boolean repeated = false;
        for (SupportingDocument document : documents) {
            repeated = !names.add(comparableNameOf(document)) || repeated;
        }

        return repeated;
    }

    private static String comparableNameOf(SupportingDocument document) {
        return Normalizer.normalize(document.getName().getValue(), Normalizer.Form.NFC).toLowerCase(Locale.ROOT);
    }

    public List<SupportingDocument> asList() {
        return documents;
    }
}
