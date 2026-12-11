package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;

import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class OrderIntake {

    private final OrderStore store = new OrderRepository();
    private final OrderSealer sealer;
    private final SignatureVerifier verifier;

    public OrderIntake(FieldCipher cipher, SignatureVerifier verifier) {
        this.sealer = new OrderSealer(cipher);
        this.verifier = verifier;
    }

    public OrderWrite prepare(SignedOrder order, SessionClaims requester) throws GeneralSecurityException {
        return new OrderInsertion(requester, sealer.seal(order), store, verifier);
    }
}
