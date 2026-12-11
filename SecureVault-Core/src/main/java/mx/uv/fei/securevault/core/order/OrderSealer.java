package mx.uv.fei.securevault.core.order;


import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;

import mx.uv.fei.securevault.core.domain.DocumentIndex;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.SupportingDocument;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.FieldLocation;


final class OrderSealer {

    private final FieldCipher cipher;

    OrderSealer(FieldCipher cipher) {
        this.cipher = cipher;
    }

    SealedOrder seal(SignedOrder signed) throws GeneralSecurityException {
        NewOrder order = signed.getOrder();
        Folio folio = order.getFolio();

        return new SealedOrder(signed, encryptText(order.getAmount().getValue(), OrderFieldLocations.amount(folio)),
                encryptText(order.getBeneficiary().getValue(), OrderFieldLocations.beneficiary(folio)),
                encryptText(order.getDescription().getValue(), OrderFieldLocations.description(folio)),
                sealDocuments(folio, order.getDocuments()));
    }

    private List<SealedDocument> sealDocuments(Folio folio, SupportingDocuments documents)
            throws GeneralSecurityException {
        List<SealedDocument> sealed = new ArrayList<>();
        int position = DocumentIndex.FIRST;
        for (SupportingDocument document : documents.asList()) {
            sealed.add(sealDocument(folio, DocumentIndex.of(position), document));
            position++;
        }

        return sealed;
    }

    private SealedDocument sealDocument(Folio folio, DocumentIndex index, SupportingDocument document)
            throws GeneralSecurityException {
        return new SealedDocument(index,
                encryptText(document.getName().getValue(), OrderFieldLocations.documentName(folio, index)),
                document.getHash(),
                document.encryptWith(content -> cipher.encrypt(content,
                        OrderFieldLocations.documentContent(folio, index))));
    }

    private byte[] encryptText(String text, FieldLocation location) throws GeneralSecurityException {
        return cipher.encrypt(text.getBytes(StandardCharsets.UTF_8), location);
    }
}
