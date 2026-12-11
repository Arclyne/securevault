package mx.uv.fei.securevault.core.provisioning;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPublicKey;
import java.util.List;

import mx.uv.fei.securevault.core.domain.Username;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class PublicKeyProvisionerTest {

    private static final String OPERATOR_DER = "/certificates/operador1.cer";
    private static final String OPERATOR_PEM = "/certificates/operador1-pem.cer";
    private static final String AUTHORIZER_DER = "/certificates/autorizador1.cer";
    private static final String OPERATOR_EC = "/certificates/operador1-ec.cer";
    private static final String OPERATOR_EXPIRED = "/certificates/operador1-expired.cer";
    private static final String OPERATOR_CA_SIGNED = "/certificates/operador1-ca-signed.cer";
    private static final String OPERATOR_WITH_AUTHORIZER_UNIT = "/certificates/operador1-ou-autorizador1.cer";
    private static final String CERTIFICATE_TYPE = "X.509";
    private static final String SQL_FILE = "llaves-usuarios.sql";
    private static final String OPERATOR = "operador1";
    private static final String AUTHORIZER = "autorizador1";
    private static final String INVALID_USER_FILE = "Operador1.cer";
    private static final String WRONG_EXTENSION_FILE = "operador1.pem";
    private static final String OTHER_FOLDER = "otra";
    private static final String MISSING_FILE = "autorizador2.cer";
    private static final int SQL_FILE_ARGUMENT = 0;
    private static final int FIRST_CERTIFICATE_ARGUMENT = 1;
    private static final int USE_DATABASE_LINE = 0;
    private static final int UPDATE_LINE = 1;
    private static final int CHECK_LINE = 2;
    private static final int LINES_FOR_TWO_USERS = 5;
    private static final byte[] EXISTING_SQL = "existing".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NOT_A_CERTIFICATE = "not a certificate".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path folder;

    @Test
    public void run_DerCertificate_ReturnsOk() throws Exception {
        assertEquals(PublicKeyProvisioner.EXIT_OK, PublicKeyProvisioner.run(arguments(
                certificate(OPERATOR_DER, OPERATOR))));
    }

    @Test
    public void run_DerCertificate_WritesUseDatabaseFirst() throws Exception {
        PublicKeyProvisioner.run(arguments(certificate(OPERATOR_DER, OPERATOR)));

        assertEquals(TotpEnrollment.SQL_USE_DATABASE, sqlLines().get(USE_DATABASE_LINE));
    }

    @Test
    public void run_DerCertificate_WritesCertificateKey() throws Exception {
        PublicKeyProvisioner.run(arguments(certificate(OPERATOR_DER, OPERATOR)));

        assertEquals(enrollmentOf(OPERATOR_DER, OPERATOR).toSqlStatement(), sqlLines().get(UPDATE_LINE));
    }

    @Test
    public void run_DerCertificate_WritesCheckAfterUpdates() throws Exception {
        PublicKeyProvisioner.run(arguments(certificate(OPERATOR_DER, OPERATOR)));

        assertEquals(enrollmentOf(OPERATOR_DER, OPERATOR).toCheckStatement(), sqlLines().get(CHECK_LINE));
    }

    @Test
    public void run_PemCertificate_WritesCertificateKey() throws Exception {
        PublicKeyProvisioner.run(arguments(certificate(OPERATOR_PEM, OPERATOR)));

        assertEquals(enrollmentOf(OPERATOR_DER, OPERATOR).toSqlStatement(), sqlLines().get(UPDATE_LINE));
    }

    @Test
    public void run_TwoCertificates_WritesUpdateAndCheckPerUser() throws Exception {
        PublicKeyProvisioner.run(arguments(certificate(OPERATOR_DER, OPERATOR),
                certificate(AUTHORIZER_DER, AUTHORIZER)));

        assertEquals(LINES_FOR_TWO_USERS, sqlLines().size());
    }

    @Test
    public void run_CommonNameOfOtherUser_ReturnsInvalidCertificate() throws Exception {
        assertEquals(PublicKeyProvisioner.EXIT_INVALID_CERTIFICATE, PublicKeyProvisioner.run(arguments(
                certificate(OPERATOR_DER, AUTHORIZER))));
    }

    @Test
    public void run_OtherAttributeAfterCommonName_ReturnsOk() throws Exception {
        assertEquals(PublicKeyProvisioner.EXIT_OK, PublicKeyProvisioner.run(arguments(
                certificate(OPERATOR_WITH_AUTHORIZER_UNIT, OPERATOR))));
    }

    @Test
    public void run_UsernameOnlyInOtherAttribute_ReturnsInvalidCertificate() throws Exception {
        assertEquals(PublicKeyProvisioner.EXIT_INVALID_CERTIFICATE, PublicKeyProvisioner.run(arguments(
                certificate(OPERATOR_WITH_AUTHORIZER_UNIT, AUTHORIZER))));
    }

    @Test
    public void run_ExpiredCertificate_ReturnsInvalidCertificate() throws Exception {
        assertEquals(PublicKeyProvisioner.EXIT_INVALID_CERTIFICATE, PublicKeyProvisioner.run(arguments(
                certificate(OPERATOR_EXPIRED, OPERATOR))));
    }

    @Test
    public void run_CertificateSignedByAnotherKey_ReturnsInvalidCertificate() throws Exception {
        assertEquals(PublicKeyProvisioner.EXIT_INVALID_CERTIFICATE, PublicKeyProvisioner.run(arguments(
                certificate(OPERATOR_CA_SIGNED, OPERATOR))));
    }

    @Test
    public void run_EllipticCurveCertificate_ReturnsInvalidCertificate() throws Exception {
        assertEquals(PublicKeyProvisioner.EXIT_INVALID_CERTIFICATE, PublicKeyProvisioner.run(arguments(
                certificate(OPERATOR_EC, OPERATOR))));
    }

    @Test
    public void run_NotACertificate_ReturnsInvalidCertificate() throws Exception {
        Path file = Files.write(folder.resolve(OPERATOR + PublicKeyProvisioner.CERTIFICATE_EXTENSION),
                NOT_A_CERTIFICATE);

        assertEquals(PublicKeyProvisioner.EXIT_INVALID_CERTIFICATE, PublicKeyProvisioner.run(arguments(file)));
    }

    @Test
    public void run_MissingCertificate_ReturnsInvalidCertificate() {
        assertEquals(PublicKeyProvisioner.EXIT_INVALID_CERTIFICATE, PublicKeyProvisioner.run(arguments(
                folder.resolve(MISSING_FILE))));
    }

    @Test
    public void run_OneInvalidCertificate_WritesNoSql() throws Exception {
        PublicKeyProvisioner.run(arguments(certificate(OPERATOR_DER, OPERATOR),
                certificate(OPERATOR_DER, AUTHORIZER)));

        assertFalse(Files.exists(folder.resolve(SQL_FILE)));
    }

    @Test
    public void run_WrongExtension_ReturnsUsage() throws Exception {
        Path file = copy(OPERATOR_DER, folder.resolve(WRONG_EXTENSION_FILE));

        assertEquals(PublicKeyProvisioner.EXIT_USAGE, PublicKeyProvisioner.run(arguments(file)));
    }

    @Test
    public void run_InvalidUsername_ReturnsUsage() throws Exception {
        Path file = copy(OPERATOR_DER, folder.resolve(INVALID_USER_FILE));

        assertEquals(PublicKeyProvisioner.EXIT_USAGE, PublicKeyProvisioner.run(arguments(file)));
    }

    @Test
    public void run_RepeatedUsername_ReturnsUsage() throws Exception {
        Path otherFolder = Files.createDirectory(folder.resolve(OTHER_FOLDER));
        Path repeated = copy(OPERATOR_DER, otherFolder.resolve(OPERATOR + PublicKeyProvisioner.CERTIFICATE_EXTENSION));

        assertEquals(PublicKeyProvisioner.EXIT_USAGE, PublicKeyProvisioner.run(arguments(
                certificate(OPERATOR_DER, OPERATOR), repeated)));
    }

    @Test
    public void run_NoCertificates_ReturnsUsage() {
        assertEquals(PublicKeyProvisioner.EXIT_USAGE, PublicKeyProvisioner.run(arguments()));
    }

    @Test
    public void run_NoArguments_ReturnsUsage() {
        assertEquals(PublicKeyProvisioner.EXIT_USAGE, PublicKeyProvisioner.run(new String[0]));
    }

    @Test
    public void run_ExistingOutput_ReturnsWriteFailed() throws Exception {
        Files.write(folder.resolve(SQL_FILE), EXISTING_SQL);

        assertEquals(PublicKeyProvisioner.EXIT_WRITE_FAILED, PublicKeyProvisioner.run(arguments(
                certificate(OPERATOR_DER, OPERATOR))));
    }

    @Test
    public void run_ExistingOutput_KeepsIt() throws Exception {
        Files.write(folder.resolve(SQL_FILE), EXISTING_SQL);
        PublicKeyProvisioner.run(arguments(certificate(OPERATOR_DER, OPERATOR)));

        assertArrayEquals(EXISTING_SQL, Files.readAllBytes(folder.resolve(SQL_FILE)));
    }

    private String[] arguments(Path... certificates) {
        String[] arguments = new String[FIRST_CERTIFICATE_ARGUMENT + certificates.length];
        arguments[SQL_FILE_ARGUMENT] = folder.resolve(SQL_FILE).toString();
        for (int index = 0; index < certificates.length; index++) {
            arguments[FIRST_CERTIFICATE_ARGUMENT + index] = certificates[index].toString();
        }

        return arguments;
    }

    private Path certificate(String resource, String username) throws IOException {
        return copy(resource, folder.resolve(username + PublicKeyProvisioner.CERTIFICATE_EXTENSION));
    }

    private Path copy(String resource, Path target) throws IOException {
        try (InputStream input = PublicKeyProvisionerTest.class.getResourceAsStream(resource)) {
            Files.copy(input, target);
        }

        return target;
    }

    private List<String> sqlLines() throws IOException {
        return Files.readAllLines(folder.resolve(SQL_FILE), StandardCharsets.UTF_8);
    }

    private PublicKeyEnrollment enrollmentOf(String resource, String username) throws Exception {
        RSAPublicKey key;
        try (InputStream input = PublicKeyProvisionerTest.class.getResourceAsStream(resource)) {
            key = (RSAPublicKey) CertificateFactory.getInstance(CERTIFICATE_TYPE).generateCertificate(input)
                    .getPublicKey();
        }

        return new PublicKeyEnrollment(Username.of(username), key);
    }
}
