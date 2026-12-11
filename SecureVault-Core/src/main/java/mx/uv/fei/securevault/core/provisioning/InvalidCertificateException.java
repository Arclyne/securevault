package mx.uv.fei.securevault.core.provisioning;


import java.nio.file.Path;


public final class InvalidCertificateException extends Exception {

    private static final long serialVersionUID = 1L;
    private static final String MESSAGE_PREFIX = "Rejected the certificate ";

    public InvalidCertificateException(Path file, Throwable cause) {
        super(MESSAGE_PREFIX + file, cause);
    }
}
