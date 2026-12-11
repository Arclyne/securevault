package mx.uv.fei.securevault.core.session;


import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.UUID;

import javax.crypto.SecretKey;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import mx.uv.fei.securevault.core.user.AccountSummary;


public final class TokenCodec {

    public static final Duration LIFETIME = Duration.ofMinutes(15);
    public static final String HEADER_JSON = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    public static final int SIGNATURE_LENGTH = 32;
    public static final String SUBJECT_CLAIM = "sub";
    public static final String USERNAME_CLAIM = "usr";
    public static final String ROLE_CLAIM = "rol";
    public static final String TOKEN_ID_CLAIM = "jti";
    public static final String ISSUED_AT_CLAIM = "iat";
    public static final String EXPIRES_AT_CLAIM = "exp";
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();
    private static final String ENCODED_HEADER = ENCODER.encodeToString(HEADER_JSON.getBytes(StandardCharsets.UTF_8));
    private static final String UNKNOWN_ROLE_MESSAGE = "Unknown role in token";
    private static final String NON_CANONICAL_ID_MESSAGE = "Token id is not a canonical UUID";

    private final MessageAuthenticator authenticator;
    private final Clock clock;

    public TokenCodec(SecretKey key, Clock clock) {
        this.authenticator = new MessageAuthenticator(key);
        this.clock = clock;
    }

    public IssuedToken issue(AccountSummary account) throws GeneralSecurityException {
        Instant issuedAt = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        SessionClaims claims = new SessionClaims(account.getId(), account.getUsername(), account.getRole(),
                UUID.randomUUID().toString(), issuedAt, issuedAt.plus(LIFETIME));
        String payload = ENCODER.encodeToString(payloadOf(claims).toString().getBytes(StandardCharsets.UTF_8));
        String signature = ENCODER.encodeToString(authenticator.sign(ENCODED_HEADER + SessionToken.SEPARATOR + payload));

        return new IssuedToken(new SessionToken(ENCODED_HEADER, payload, signature), claims);
    }

    public SessionClaims read(SessionToken token) throws InvalidSessionException, GeneralSecurityException {
        if (!ENCODED_HEADER.equals(token.getHeader())) {
            throw malformed();
        }
        requireValidSignature(token);
        SessionClaims claims = claimsOf(token.getPayload());
        Instant now = clock.instant();
        if (!isPlausible(claims, now)) {
            throw new InvalidSessionException(SessionFailure.forSession(SessionProblem.MALFORMED, claims));
        }
        if (!now.isBefore(claims.getExpiresAt())) {
            throw new InvalidSessionException(SessionFailure.forSession(SessionProblem.EXPIRED, claims));
        }

        return claims;
    }

    private void requireValidSignature(SessionToken token) throws InvalidSessionException, GeneralSecurityException {
        byte[] signature = decodeCanonical(token.getSignature());
        if (signature.length != SIGNATURE_LENGTH) {
            throw malformed();
        }
        if (!authenticator.matches(token.getSignedPart(), signature)) {
            throw new InvalidSessionException(SessionFailure.anonymous(SessionProblem.BAD_SIGNATURE));
        }
    }

    private static boolean isPlausible(SessionClaims claims, Instant now) {
        return !claims.getIssuedAt().isAfter(now)
                && !claims.getExpiresAt().isAfter(claims.getIssuedAt().plus(LIFETIME));
    }

    private static byte[] decodeCanonical(String part) throws InvalidSessionException {
        byte[] decoded;
        try {
            decoded = DECODER.decode(part);
        } catch (IllegalArgumentException e) {
            throw malformed(e);
        }
        if (!ENCODER.encodeToString(decoded).equals(part)) {
            throw malformed();
        }

        return decoded;
    }

    private static SessionClaims claimsOf(String encodedPayload) throws InvalidSessionException {
        SessionClaims claims;
        try {
            JsonObject payload = JsonParser.parseString(new String(decodeCanonical(encodedPayload),
                    StandardCharsets.UTF_8)).getAsJsonObject();
            claims = new SessionClaims(Long.parseLong(textClaim(payload, SUBJECT_CLAIM)),
                    Username.of(textClaim(payload, USERNAME_CLAIM)), roleOf(textClaim(payload, ROLE_CLAIM)),
                    tokenIdOf(textClaim(payload, TOKEN_ID_CLAIM)),
                    Instant.ofEpochSecond(numberClaim(payload, ISSUED_AT_CLAIM)),
                    Instant.ofEpochSecond(numberClaim(payload, EXPIRES_AT_CLAIM)));
        } catch (JsonParseException | IllegalArgumentException | IllegalStateException | DateTimeException e) {
            throw malformed(e);
        }

        return claims;
    }

    private static JsonObject payloadOf(SessionClaims claims) {
        JsonObject payload = new JsonObject();
        payload.addProperty(SUBJECT_CLAIM, String.valueOf(claims.getUserId()));
        payload.addProperty(USERNAME_CLAIM, claims.getUsername().getValue());
        payload.addProperty(ROLE_CLAIM, claims.getRole().getDatabaseValue());
        payload.addProperty(TOKEN_ID_CLAIM, claims.getTokenId());
        payload.addProperty(ISSUED_AT_CLAIM, claims.getIssuedAt().getEpochSecond());
        payload.addProperty(EXPIRES_AT_CLAIM, claims.getExpiresAt().getEpochSecond());

        return payload;
    }

    private static String textClaim(JsonObject payload, String name) throws InvalidSessionException {
        JsonElement field = payload.get(name);
        if (field == null || !field.isJsonPrimitive() || !field.getAsJsonPrimitive().isString()) {
            throw malformed();
        }

        return field.getAsString();
    }

    private static long numberClaim(JsonObject payload, String name) throws InvalidSessionException {
        JsonElement field = payload.get(name);
        if (field == null || !field.isJsonPrimitive() || !field.getAsJsonPrimitive().isNumber()) {
            throw malformed();
        }

        return field.getAsLong();
    }

    private static Role roleOf(String value) {
        return Role.fromDatabaseValue(value).orElseThrow(() -> new IllegalArgumentException(UNKNOWN_ROLE_MESSAGE));
    }

    private static String tokenIdOf(String value) {
        if (!UUID.fromString(value).toString().equals(value)) {
            throw new IllegalArgumentException(NON_CANONICAL_ID_MESSAGE);
        }

        return value;
    }

    private static InvalidSessionException malformed() {
        return new InvalidSessionException(SessionFailure.anonymous(SessionProblem.MALFORMED));
    }

    private static InvalidSessionException malformed(Throwable cause) {
        return new InvalidSessionException(SessionFailure.anonymous(SessionProblem.MALFORMED), cause);
    }
}
