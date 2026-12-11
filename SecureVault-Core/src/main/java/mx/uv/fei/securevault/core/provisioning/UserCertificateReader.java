package mx.uv.fei.securevault.core.provisioning;


import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.security.auth.x500.X500Principal;

import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.PublicKeyReader;


public final class UserCertificateReader {

    private static final String CERTIFICATE_TYPE = "X.509";
    private static final String COMMON_NAME = "CN";
    private static final String SUBJECT_MISMATCH_MESSAGE = "Certificate common name does not match the username";
    private static final String UNREADABLE_SUBJECT_MESSAGE = "Certificate subject cannot be read";

    private UserCertificateReader() {
    }

    public static RSAPublicKey read(Path file, Username username) throws IOException, GeneralSecurityException {
        X509Certificate certificate;
        try (InputStream input = Files.newInputStream(file)) {
            certificate = (X509Certificate) CertificateFactory.getInstance(CERTIFICATE_TYPE)
                    .generateCertificate(input);
        }
        certificate.checkValidity();
        certificate.verify(certificate.getPublicKey());
        if (!hasCommonName(certificate, username)) {
            throw new CertificateException(SUBJECT_MISMATCH_MESSAGE);
        }

        return PublicKeyReader.read(certificate.getPublicKey().getEncoded());
    }

    private static boolean hasCommonName(X509Certificate certificate, Username username) throws CertificateException {
        LdapName subject;
        try {
            subject = new LdapName(certificate.getSubjectX500Principal().getName(X500Principal.RFC2253));
        } catch (InvalidNameException e) {
            throw new CertificateException(UNREADABLE_SUBJECT_MESSAGE, e);
        }
        boolean matches = false;
        for (Rdn rdn : subject.getRdns()) {
            matches = matches || COMMON_NAME.equalsIgnoreCase(rdn.getType())
                    && username.getValue().equals(rdn.getValue());
        }

        return matches;
    }
}
