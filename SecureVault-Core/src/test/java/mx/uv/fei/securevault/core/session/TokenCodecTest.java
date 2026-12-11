package mx.uv.fei.securevault.core.session;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;

import javax.crypto.spec.SecretKeySpec;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.protocol.MutableClock;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import org.junit.jupiter.api.Test;


public class TokenCodecTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00.750Z");
    private static final Instant NOW_IN_SECONDS = Instant.parse("2026-12-11T17:00:00Z");
    private static final Duration ONE_SECOND = Duration.ofSeconds(1);
    private static final Duration FIFTEEN_MINUTES = Duration.ofMinutes(15);
    private static final String SEPARATOR_REGEX = "\\.";
    private static final int PART_COUNT = 3;
    private static final int HEADER_PART = 0;
    private static final int PAYLOAD_PART = 1;
    private static final int SIGNATURE_PART = 2;
    private static final int FLIPPED_BYTE = 5;
    private static final int LOWEST_BIT = 1;
    private static final int TRUNCATED_SIGNATURE_LENGTH = 31;
    private static final String BASE64URL_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    private static final String ALG_NONE_HEADER = "{\"alg\":\"none\",\"typ\":\"JWT\"}";
    private static final String REORDERED_HEADER = "{\"typ\":\"JWT\",\"alg\":\"HS256\"}";
    private static final String OPERATOR_ROLE = "\"rol\":\"OPERADOR\"";
    private static final String AUDITOR_ROLE = "\"rol\":\"AUDITOR\"";
    private static final String NOT_JSON = "not json";
    private static final String SINGLE_CHARACTER = "a";
    private static final String PAYLOAD_FORMAT = "{\"sub\":\"1\",\"usr\":\"operador1\",\"rol\":\"%s\","
            + "\"jti\":\"%s\",\"iat\":%d,\"exp\":%s}";
    private static final String DATABASE_OPERATOR_ROLE = "OPERADOR";
    private static final String UNKNOWN_ROLE = "ADMIN";
    private static final String TOKEN_ID = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String UPPERCASE_TOKEN_ID = "3F2B8C1E-5A7D-4E2F-9B1C-0D6E8F4A2C71";
    private static final long ISSUED_AT = 1797008400L;
    private static final long FUTURE_ISSUED_AT = 1797008460L;
    private static final String EXPIRES_AT = "1797009300";
    private static final String TEXT_EXPIRES_AT = "\"1797009300\"";
    private static final String LATE_EXPIRES_AT = "1797009360";
    private static final byte[] OTHER_KEY_BYTES = new byte[32];

    private final MutableClock clock = new MutableClock(NOW);
    private final TokenCodec codec = TestSessions.codec(clock);

    @Test
    public void issue_Account_HasThreeParts() throws Exception {
        assertEquals(PART_COUNT, partsOf(issuedValue()).length);
    }

    @Test
    public void issue_Account_UsesHs256Header() throws Exception {
        assertEquals(TokenCodec.HEADER_JSON, decodedPart(issuedValue(), HEADER_PART));
    }

    @Test
    public void issue_Account_ExpiresAfterLifetimeInWholeSeconds() throws Exception {
        SessionClaims claims = codec.issue(TestSessions.OPERATOR).getClaims();

        assertEquals(NOW_IN_SECONDS.plus(FIFTEEN_MINUTES), claims.getExpiresAt());
    }

    @Test
    public void issue_TwoTokens_UseDifferentIds() throws Exception {
        String firstId = codec.issue(TestSessions.OPERATOR).getClaims().getTokenId();

        String secondId = codec.issue(TestSessions.OPERATOR).getClaims().getTokenId();

        assertNotEquals(firstId, secondId);
    }

    @Test
    public void read_IssuedToken_ReturnsUsername() throws Exception {
        assertEquals(TestSessions.OPERATOR.getUsername(), readValue(issuedValue()).getUsername());
    }

    @Test
    public void read_IssuedToken_ReturnsRole() throws Exception {
        assertEquals(Role.OPERATOR, readValue(issuedValue()).getRole());
    }

    @Test
    public void read_IssuedToken_ReturnsUserId() throws Exception {
        assertEquals(TestSessions.OPERATOR_ID, readValue(issuedValue()).getUserId());
    }

    @Test
    public void read_IssuedToken_ReturnsSameTokenId() throws Exception {
        IssuedToken token = codec.issue(TestSessions.OPERATOR);

        assertEquals(token.getClaims().getTokenId(), codec.read(token.getToken()).getTokenId());
    }

    @Test
    public void read_RoleChangedInPayload_ThrowsBadSignature() throws Exception {
        String[] parts = partsOf(issuedValue());
        String payload = new String(Base64.getUrlDecoder().decode(parts[PAYLOAD_PART]), StandardCharsets.UTF_8);
        parts[PAYLOAD_PART] = encode(payload.replace(OPERATOR_ROLE, AUDITOR_ROLE));

        assertEquals(SessionProblem.BAD_SIGNATURE, problemOf(String.join(SessionToken.SEPARATOR, parts)));
    }

    @Test
    public void read_FlippedPayloadBit_ThrowsBadSignature() throws Exception {
        String[] parts = partsOf(issuedValue());
        parts[PAYLOAD_PART] = encode(flipBit(Base64.getUrlDecoder().decode(parts[PAYLOAD_PART])));

        assertEquals(SessionProblem.BAD_SIGNATURE, problemOf(String.join(SessionToken.SEPARATOR, parts)));
    }

    @Test
    public void read_FlippedSignatureBit_ThrowsBadSignature() throws Exception {
        String[] parts = partsOf(issuedValue());
        parts[SIGNATURE_PART] = encode(flipBit(Base64.getUrlDecoder().decode(parts[SIGNATURE_PART])));

        assertEquals(SessionProblem.BAD_SIGNATURE, problemOf(String.join(SessionToken.SEPARATOR, parts)));
    }

    @Test
    public void read_TokenFromOtherKey_ThrowsBadSignature() throws Exception {
        TokenCodec otherCodec = new TokenCodec(new SecretKeySpec(OTHER_KEY_BYTES, MessageAuthenticator.ALGORITHM),
                clock);

        assertEquals(SessionProblem.BAD_SIGNATURE,
                problemOf(otherCodec.issue(TestSessions.OPERATOR).getToken().getValue()));
    }

    @Test
    public void read_AlgNoneHeader_ThrowsMalformed() throws Exception {
        String[] parts = partsOf(issuedValue());
        parts[HEADER_PART] = encode(ALG_NONE_HEADER);

        assertEquals(SessionProblem.MALFORMED, problemOf(String.join(SessionToken.SEPARATOR, parts)));
    }

    @Test
    public void read_SignedReorderedHeader_ThrowsMalformed() throws Exception {
        String payload = String.format(PAYLOAD_FORMAT, DATABASE_OPERATOR_ROLE, TOKEN_ID, ISSUED_AT, EXPIRES_AT);

        assertEquals(SessionProblem.MALFORMED, problemOf(signedToken(REORDERED_HEADER, payload)));
    }

    @Test
    public void read_SignatureWithSpareBitsSet_ThrowsMalformed() throws Exception {
        String token = issuedValue();
        int lastIndex = token.length() - 1;
        int changedDigit = BASE64URL_ALPHABET.indexOf(token.charAt(lastIndex)) ^ LOWEST_BIT;

        assertEquals(SessionProblem.MALFORMED,
                problemOf(token.substring(0, lastIndex) + BASE64URL_ALPHABET.charAt(changedDigit)));
    }

    @Test
    public void read_TruncatedSignature_ThrowsMalformed() throws Exception {
        String[] parts = partsOf(issuedValue());
        byte[] signature = Base64.getUrlDecoder().decode(parts[SIGNATURE_PART]);
        parts[SIGNATURE_PART] = encode(Arrays.copyOf(signature, TRUNCATED_SIGNATURE_LENGTH));

        assertEquals(SessionProblem.MALFORMED, problemOf(String.join(SessionToken.SEPARATOR, parts)));
    }

    @Test
    public void read_SignatureOfOneCharacter_ThrowsMalformed() throws Exception {
        String[] parts = partsOf(issuedValue());
        parts[SIGNATURE_PART] = SINGLE_CHARACTER;

        assertEquals(SessionProblem.MALFORMED, problemOf(String.join(SessionToken.SEPARATOR, parts)));
    }

    @Test
    public void read_SignedValidPayload_ReturnsClaims() throws Exception {
        String payload = String.format(PAYLOAD_FORMAT, DATABASE_OPERATOR_ROLE, TOKEN_ID, ISSUED_AT, EXPIRES_AT);

        assertEquals(TOKEN_ID, readValue(signedToken(payload)).getTokenId());
    }

    @Test
    public void read_SignedPayloadNotJson_ThrowsMalformed() throws Exception {
        assertEquals(SessionProblem.MALFORMED, problemOf(signedToken(NOT_JSON)));
    }

    @Test
    public void read_SignedPayloadWithUnknownRole_ThrowsMalformed() throws Exception {
        String payload = String.format(PAYLOAD_FORMAT, UNKNOWN_ROLE, TOKEN_ID, ISSUED_AT, EXPIRES_AT);

        assertEquals(SessionProblem.MALFORMED, problemOf(signedToken(payload)));
    }

    @Test
    public void read_SignedPayloadWithUppercaseTokenId_ThrowsMalformed() throws Exception {
        String payload = String.format(PAYLOAD_FORMAT, DATABASE_OPERATOR_ROLE, UPPERCASE_TOKEN_ID, ISSUED_AT,
                EXPIRES_AT);

        assertEquals(SessionProblem.MALFORMED, problemOf(signedToken(payload)));
    }

    @Test
    public void read_SignedPayloadWithTextExpiry_ThrowsMalformed() throws Exception {
        String payload = String.format(PAYLOAD_FORMAT, DATABASE_OPERATOR_ROLE, TOKEN_ID, ISSUED_AT, TEXT_EXPIRES_AT);

        assertEquals(SessionProblem.MALFORMED, problemOf(signedToken(payload)));
    }

    @Test
    public void read_SignedPayloadIssuedInFuture_ThrowsMalformed() throws Exception {
        String payload = String.format(PAYLOAD_FORMAT, DATABASE_OPERATOR_ROLE, TOKEN_ID, FUTURE_ISSUED_AT,
                EXPIRES_AT);

        assertEquals(SessionProblem.MALFORMED, problemOf(signedToken(payload)));
    }

    @Test
    public void read_SignedPayloadLivingLongerThanLifetime_ThrowsMalformed() throws Exception {
        String payload = String.format(PAYLOAD_FORMAT, DATABASE_OPERATOR_ROLE, TOKEN_ID, ISSUED_AT, LATE_EXPIRES_AT);

        assertEquals(SessionProblem.MALFORMED, problemOf(signedToken(payload)));
    }

    @Test
    public void read_AtExpiry_ThrowsExpired() throws Exception {
        String token = issuedValue();
        clock.setInstant(NOW_IN_SECONDS.plus(FIFTEEN_MINUTES));

        assertEquals(SessionProblem.EXPIRED, problemOf(token));
    }

    @Test
    public void read_AtExpiry_ReportsUsername() throws Exception {
        String token = issuedValue();
        clock.setInstant(NOW_IN_SECONDS.plus(FIFTEEN_MINUTES));

        assertEquals(Optional.of(TestSessions.OPERATOR.getUsername()), failureOf(token).getKnownUsername());
    }

    @Test
    public void read_AtExpiry_ReportsTokenId() throws Exception {
        IssuedToken token = codec.issue(TestSessions.OPERATOR);
        clock.setInstant(NOW_IN_SECONDS.plus(FIFTEEN_MINUTES));

        assertEquals(Optional.of(token.getClaims().getTokenId()),
                failureOf(token.getToken().getValue()).getKnownTokenId());
    }

    @Test
    public void read_OneSecondBeforeExpiry_ReturnsClaims() throws Exception {
        String token = issuedValue();
        clock.setInstant(NOW_IN_SECONDS.plus(FIFTEEN_MINUTES).minus(ONE_SECOND));

        assertEquals(TestSessions.OPERATOR.getUsername(), readValue(token).getUsername());
    }

    private String issuedValue() throws Exception {
        return codec.issue(TestSessions.OPERATOR).getToken().getValue();
    }

    private SessionClaims readValue(String value) throws Exception {
        return codec.read(SessionToken.parse(value));
    }

    private SessionFailure failureOf(String value) {
        InvalidSessionException rejection = assertThrows(InvalidSessionException.class, () -> readValue(value));

        return rejection.getFailure();
    }

    private SessionProblem problemOf(String value) {
        return failureOf(value).getProblem();
    }

    private static String[] partsOf(String token) {
        return token.split(SEPARATOR_REGEX);
    }

    private static String decodedPart(String token, int part) {
        return new String(Base64.getUrlDecoder().decode(partsOf(token)[part]), StandardCharsets.UTF_8);
    }

    private static String encode(String text) {
        return encode(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static byte[] flipBit(byte[] bytes) {
        byte[] flipped = bytes.clone();
        flipped[FLIPPED_BYTE] ^= LOWEST_BIT;

        return flipped;
    }

    private static String signedToken(String payload) throws Exception {
        return signedToken(TokenCodec.HEADER_JSON, payload);
    }

    private static String signedToken(String header, String payload) throws Exception {
        String unsigned = encode(header) + SessionToken.SEPARATOR + encode(payload);
        byte[] signature = new MessageAuthenticator(TestSecretKeys.tokenKey()).sign(unsigned);

        return unsigned + SessionToken.SEPARATOR + encode(signature);
    }
}
