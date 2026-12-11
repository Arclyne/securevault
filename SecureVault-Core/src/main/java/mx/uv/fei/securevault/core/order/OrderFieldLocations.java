package mx.uv.fei.securevault.core.order;


import mx.uv.fei.securevault.core.domain.DocumentIndex;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.security.FieldLocation;


public final class OrderFieldLocations {

    private static final String ORDERS_TABLE = "ordenes";
    private static final String DOCUMENTS_TABLE = "orden_documentos";
    private static final String AMOUNT_COLUMN = "monto_cifrado";
    private static final String BENEFICIARY_COLUMN = "beneficiario_cifrado";
    private static final String DESCRIPTION_COLUMN = "descripcion_cifrada";
    private static final String DOCUMENT_NAME_COLUMN = "nombre_cifrado";
    private static final String DOCUMENT_CONTENT_COLUMN = "contenido_cifrado";
    private static final String DOCUMENT_KEY_SEPARATOR = "/";

    private OrderFieldLocations() {
    }

    public static FieldLocation amount(Folio folio) {
        return new FieldLocation(ORDERS_TABLE, AMOUNT_COLUMN, folio.getValue());
    }

    public static FieldLocation beneficiary(Folio folio) {
        return new FieldLocation(ORDERS_TABLE, BENEFICIARY_COLUMN, folio.getValue());
    }

    public static FieldLocation description(Folio folio) {
        return new FieldLocation(ORDERS_TABLE, DESCRIPTION_COLUMN, folio.getValue());
    }

    public static FieldLocation documentName(Folio folio, DocumentIndex index) {
        return new FieldLocation(DOCUMENTS_TABLE, DOCUMENT_NAME_COLUMN, documentKey(folio, index));
    }

    public static FieldLocation documentContent(Folio folio, DocumentIndex index) {
        return new FieldLocation(DOCUMENTS_TABLE, DOCUMENT_CONTENT_COLUMN, documentKey(folio, index));
    }

    private static String documentKey(Folio folio, DocumentIndex index) {
        return folio.getValue() + DOCUMENT_KEY_SEPARATOR + index.getValue();
    }
}
