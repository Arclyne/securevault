package mx.uv.fei.securevault.client.controller;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.time.Clock;
import java.util.Arrays;

import mx.uv.fei.securevault.client.crypto.DecisionSigner;
import mx.uv.fei.securevault.client.crypto.UserKeyStore;
import mx.uv.fei.securevault.client.domain.Decision;
import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.SignedDecision;
import mx.uv.fei.securevault.client.session.UserSession;


final class DecisionPrompt {

    private static final String TOTP_HEADER = "Escribe un código nuevo de tu autenticador para la orden ";

    private DecisionPrompt() {
    }

    static PreparedDecision ask(UserSession session, OrderDetail order, Decision decision)
            throws IOException, GeneralSecurityException {
        PrivateKey privateKey = openPrivateKey(session, decision);
        char[] totpCode = TotpKeypadDialog.ask(decision.getActionText(), TOTP_HEADER + order.getFolio());
        SignedDecision signed;
        try {
            signed = new DecisionSigner(Clock.systemUTC(), privateKey).sign(order, decision);
        } catch (GeneralSecurityException | RuntimeException e) {
            Arrays.fill(totpCode, '\0');
            throw e;
        }

        return new PreparedDecision(signed, totpCode);
    }

    private static PrivateKey openPrivateKey(UserSession session, Decision decision)
            throws IOException, GeneralSecurityException {
        char[] keyStorePassword = KeyStorePasswordDialog.ask(decision.getActionText());
        try {
            return UserKeyStore.loadPrivateKey(session.getUsername(), keyStorePassword);
        } finally {
            Arrays.fill(keyStorePassword, '\0');
        }
    }
}
