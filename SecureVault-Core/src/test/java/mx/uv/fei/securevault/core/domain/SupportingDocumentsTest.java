package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.Test;


public class SupportingDocumentsTest {

    private static final int HALVES = 2;
    private static final int HALF_OF_LIMIT = SupportingDocuments.MAX_TOTAL_BYTES / HALVES;
    private static final String SECOND_NAME = "segunda.pdf";
    private static final String THIRD_NAME = "tercera.pdf";
    private static final String FOURTH_NAME = "cuarta.pdf";
    private static final String UPPERCASE_PDF_NAME = "FACTURA.pdf";
    private static final String COMPOSED_NAME = "P\u00e9rez.pdf";
    private static final String DECOMPOSED_NAME = "Pe\u0301rez.pdf";
    private static final int ONE_DOCUMENT = 1;
    private static final int THIRD_POSITION = 2;

    @Test
    public void of_OneDocument_KeepsIt() {
        assertEquals(ONE_DOCUMENT, SupportingDocuments.of(Collections.singletonList(TestDocuments.pdf())).asList()
                .size());
    }

    @Test
    public void of_ThreeDocuments_KeepsOrder() {
        SupportingDocument third = TestDocuments.png();
        List<SupportingDocument> documents = Arrays.asList(TestDocuments.pdf(), TestDocuments.pdfNamed(SECOND_NAME),
                third);

        assertSame(third, SupportingDocuments.of(documents).asList().get(THIRD_POSITION));
    }

    @Test
    public void of_FourDocuments_ThrowsIllegalArgument() {
        List<SupportingDocument> documents = Arrays.asList(TestDocuments.pdf(), TestDocuments.pdfNamed(SECOND_NAME),
                TestDocuments.pdfNamed(THIRD_NAME), TestDocuments.pdfNamed(FOURTH_NAME));

        assertThrows(IllegalArgumentException.class, () -> SupportingDocuments.of(documents));
    }

    @Test
    public void of_NoDocuments_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> SupportingDocuments.of(Collections.emptyList()));
    }

    @Test
    public void of_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> SupportingDocuments.of(null));
    }

    @Test
    public void of_NullEntry_ThrowsIllegalArgument() {
        List<SupportingDocument> documents = Arrays.asList(TestDocuments.pdf(), null);

        assertThrows(IllegalArgumentException.class, () -> SupportingDocuments.of(documents));
    }

    @Test
    public void of_TotalAtLimit_KeepsBoth() {
        List<SupportingDocument> documents = Arrays.asList(
                TestDocuments.pdfOfSizeNamed(HALF_OF_LIMIT, TestDocuments.PDF_NAME),
                TestDocuments.pdfOfSizeNamed(HALF_OF_LIMIT, SECOND_NAME));

        assertEquals(documents.size(), SupportingDocuments.of(documents).asList().size());
    }

    @Test
    public void of_TotalOverLimit_ThrowsIllegalArgument() {
        List<SupportingDocument> documents = Arrays.asList(
                TestDocuments.pdfOfSizeNamed(HALF_OF_LIMIT, TestDocuments.PDF_NAME),
                TestDocuments.pdfOfSizeNamed(HALF_OF_LIMIT + 1, SECOND_NAME));

        assertThrows(IllegalArgumentException.class, () -> SupportingDocuments.of(documents));
    }

    @Test
    public void of_RepeatedName_ThrowsIllegalArgument() {
        List<SupportingDocument> documents = Arrays.asList(TestDocuments.pdf(), TestDocuments.pdf());

        assertThrows(IllegalArgumentException.class, () -> SupportingDocuments.of(documents));
    }

    @Test
    public void of_RepeatedNameBeforeLastDocument_ThrowsIllegalArgument() {
        List<SupportingDocument> documents = Arrays.asList(TestDocuments.pdf(), TestDocuments.pdf(),
                TestDocuments.png());

        assertThrows(IllegalArgumentException.class, () -> SupportingDocuments.of(documents));
    }

    @Test
    public void of_NameRepeatedInOtherCase_ThrowsIllegalArgument() {
        List<SupportingDocument> documents = Arrays.asList(TestDocuments.pdf(),
                TestDocuments.pdfNamed(UPPERCASE_PDF_NAME));

        assertThrows(IllegalArgumentException.class, () -> SupportingDocuments.of(documents));
    }

    @Test
    public void of_NameRepeatedInOtherNormalization_ThrowsIllegalArgument() {
        List<SupportingDocument> documents = Arrays.asList(TestDocuments.pdfNamed(COMPOSED_NAME),
                TestDocuments.pdfNamed(DECOMPOSED_NAME));

        assertThrows(IllegalArgumentException.class, () -> SupportingDocuments.of(documents));
    }

    @Test
    public void asList_AddDocument_ThrowsUnsupportedOperation() {
        List<SupportingDocument> documents = SupportingDocuments.of(Collections.singletonList(TestDocuments.pdf()))
                .asList();

        assertThrows(UnsupportedOperationException.class, () -> documents.add(TestDocuments.png()));
    }

    @Test
    public void of_InputListChangedAfterwards_KeepsOriginal() {
        List<SupportingDocument> input = new ArrayList<>(Collections.singletonList(TestDocuments.pdf()));
        SupportingDocuments documents = SupportingDocuments.of(input);
        input.add(TestDocuments.png());

        assertEquals(ONE_DOCUMENT, documents.asList().size());
    }
}
