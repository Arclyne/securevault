package mx.uv.fei.securevault.client.navigation;


public enum View {

    LOGIN("LoginView.fxml", "SecureVault - Iniciar sesión"),
    MFA("MfaView.fxml", "SecureVault - Verificación en dos pasos"),
    OPERATOR("OperatorView.fxml", "SecureVault - Operador"),
    AUTHORIZER("AuthorizerView.fxml", "SecureVault - Autorizador"),
    AUDITOR("AuditorView.fxml", "SecureVault - Oficial de seguridad");

    private final String fileName;
    private final String title;

    View(String fileName, String title) {
        this.fileName = fileName;
        this.title = title;
    }

    public String getFileName() {
        return fileName;
    }

    public String getTitle() {
        return title;
    }
}
