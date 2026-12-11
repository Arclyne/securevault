package mx.uv.fei.securevault.proxy.pipeline;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Base64;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import mx.uv.fei.securevault.channel.AesGcmCipher;
import mx.uv.fei.securevault.channel.ChannelAlgorithms;
import mx.uv.fei.securevault.channel.ChannelException;
import mx.uv.fei.securevault.channel.RequestOpener;
import mx.uv.fei.securevault.channel.RequestSealer;
import mx.uv.fei.securevault.channel.ResponseOpener;
import mx.uv.fei.securevault.channel.ResponseSealer;
import mx.uv.fei.securevault.channel.SealedRequest;
import mx.uv.fei.securevault.proxy.intake.FreshnessGuard;
import mx.uv.fei.securevault.proxy.listener.HandlerReply;
import mx.uv.fei.securevault.proxy.listener.ListenerRejection;
import mx.uv.fei.securevault.proxy.testing.MutableClock;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


class ClientRequestPipelineTest {

    private static final String RSA = "RSA";
    private static final long NOW_SECONDS = 1_800_000_000L;
    private static final int MAX_SKEW_SECONDS = 120;
    private static final int CAPACITY = 100;
    private static final String CLIENT_IP = "192.168.1.40";
    private static final String BODY = "{\"action\":\"PING\",\"token\":\"abc\"}";
    private static final String GARBAGE_LINE = "{\"key\":\"AAAA\"}";
    private static final String TRACE_ID = "trace-1";
    private static final long STARTUP_LEAD_SECONDS = 1000L;
    private static final String DATA_FIELD = "data";

    private static KeyPair proxyKeys;

    private MutableClock clock;
    private AesGcmCipher cipher;
    private StubCoreClient coreClient;
    private ClientRequestPipeline pipeline;

    @BeforeAll
    static void generateKeys() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(RSA);
        generator.initialize(ChannelAlgorithms.RSA_KEY_BITS);
        proxyKeys = generator.generateKeyPair();
    }

    @BeforeEach
    void setUp() {
        clock = new MutableClock(NOW_SECONDS - STARTUP_LEAD_SECONDS);
        cipher = new AesGcmCipher(new SecureRandom());
        coreClient = new StubCoreClient();
        pipeline = newPipeline(CAPACITY);
        clock.advanceSeconds(STARTUP_LEAD_SECONDS);
    }

    @Test
    void handle_FreshRequest_ReturnsCoreResponseSealed() throws GeneralSecurityException, ChannelException {
        SealedRequest request = seal();

        HandlerReply reply = pipeline.handle(request.getLine(), CLIENT_IP);

        assertEquals(StubCoreClient.CORE_RESPONSE, open(reply, request));
    }

    @Test
    void handle_FreshRequest_KeepsConnectionOpen() throws GeneralSecurityException {
        HandlerReply reply = pipeline.handle(seal().getLine(), CLIENT_IP);

        assertFalse(reply.isCloseAfter());
    }

    @Test
    void handle_FreshRequest_ForwardsDecryptedBody() throws GeneralSecurityException {
        pipeline.handle(seal().getLine(), CLIENT_IP);

        assertEquals(BODY, coreClient.getLastBody());
    }

    @Test
    void handle_FreshRequest_ForwardsClientIp() throws GeneralSecurityException {
        pipeline.handle(seal().getLine(), CLIENT_IP);

        assertEquals(CLIENT_IP, coreClient.getLastClientIp());
    }

    @Test
    void handle_ReplayedRequest_ReturnsSealedIntegrityError() throws GeneralSecurityException, ChannelException {
        SealedRequest request = seal();
        pipeline.handle(request.getLine(), CLIENT_IP);

        HandlerReply reply = pipeline.handle(request.getLine(), CLIENT_IP);

        assertEquals(ErrorCategory.INTEGRITY.getCode(), codeOf(open(reply, request)));
    }

    @Test
    void handle_ReplayedRequest_IsNotForwardedAgain() throws GeneralSecurityException {
        SealedRequest request = seal();
        pipeline.handle(request.getLine(), CLIENT_IP);

        pipeline.handle(request.getLine(), CLIENT_IP);

        assertEquals(1, coreClient.getForwardCount());
    }

    @Test
    void handle_OldTimestamp_ReturnsSealedIntegrityError() throws GeneralSecurityException, ChannelException {
        SealedRequest request = seal();
        clock.advanceSeconds(MAX_SKEW_SECONDS + 1);

        HandlerReply reply = pipeline.handle(request.getLine(), CLIENT_IP);

        assertEquals(ErrorCategory.INTEGRITY.getCode(), codeOf(open(reply, request)));
    }

    @Test
    void handle_UnreadableFrame_ReturnsPlainIntegrityError() {
        HandlerReply reply = pipeline.handle(GARBAGE_LINE, CLIENT_IP);

        assertEquals(ErrorCategory.INTEGRITY.getCode(), codeOf(reply.getLine()));
    }

    @Test
    void handle_UnreadableFrame_ClosesConnection() {
        HandlerReply reply = pipeline.handle(GARBAGE_LINE, CLIENT_IP);

        assertTrue(reply.isCloseAfter());
    }

    @Test
    void handle_CoreUnreachable_ReturnsSealedInternalError() throws GeneralSecurityException, ChannelException {
        coreClient.setOutcome(StubCoreClient.Outcome.UNREACHABLE);
        SealedRequest request = seal();

        HandlerReply reply = pipeline.handle(request.getLine(), CLIENT_IP);

        assertEquals(ErrorCategory.INTERNAL.getCode(), codeOf(open(reply, request)));
    }

    @Test
    void handle_EnvelopeTooLarge_ReturnsSealedInvalidInputError() throws GeneralSecurityException, ChannelException {
        coreClient.setOutcome(StubCoreClient.Outcome.TOO_LARGE);
        SealedRequest request = seal();

        HandlerReply reply = pipeline.handle(request.getLine(), CLIENT_IP);

        assertEquals(ErrorCategory.INVALID_INPUT.getCode(), codeOf(open(reply, request)));
    }

    @Test
    void handle_NonceCacheFull_ReturnsSealedInternalError() throws GeneralSecurityException, ChannelException {
        clock.advanceSeconds(-STARTUP_LEAD_SECONDS);
        pipeline = newPipeline(1);
        clock.advanceSeconds(STARTUP_LEAD_SECONDS);
        pipeline.handle(seal().getLine(), CLIENT_IP);
        SealedRequest request = seal();

        HandlerReply reply = pipeline.handle(request.getLine(), CLIENT_IP);

        assertEquals(ErrorCategory.INTERNAL.getCode(), codeOf(open(reply, request)));
    }

    @Test
    void reject_LineTooLong_ReturnsInvalidInputCode() {
        String reply = pipeline.reject(ListenerRejection.LINE_TOO_LONG);

        assertEquals(ErrorCategory.INVALID_INPUT.getCode(), codeOf(reply));
    }

    @Test
    void reject_InvalidLine_ReturnsIntegrityCode() {
        String reply = pipeline.reject(ListenerRejection.INVALID_LINE);

        assertEquals(ErrorCategory.INTEGRITY.getCode(), codeOf(reply));
    }

    @Test
    void reject_RateLimited_ReturnsInternalCode() {
        String reply = pipeline.reject(ListenerRejection.RATE_LIMITED);

        assertEquals(ErrorCategory.INTERNAL.getCode(), codeOf(reply));
    }

    @Test
    void reject_Busy_ReturnsInternalCode() {
        String reply = pipeline.reject(ListenerRejection.BUSY);

        assertEquals(ErrorCategory.INTERNAL.getCode(), codeOf(reply));
    }

    @Test
    void handle_TamperedCiphertext_ReturnsPlainIntegrityError() throws GeneralSecurityException {
        String tampered = flipFirstByte(seal().getLine(), DATA_FIELD);

        HandlerReply reply = pipeline.handle(tampered, CLIENT_IP);

        assertEquals(ErrorCategory.INTEGRITY.getCode(), codeOf(reply.getLine()));
    }

    @Test
    void handle_KeyWrappedForOtherProxy_ReturnsPlainIntegrityError() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(RSA);
        generator.initialize(ChannelAlgorithms.RSA_KEY_BITS);
        String foreign = new RequestSealer(generator.generateKeyPair().getPublic(), cipher, clock).seal(BODY).getLine();

        HandlerReply reply = pipeline.handle(foreign, CLIENT_IP);

        assertEquals(ErrorCategory.INTEGRITY.getCode(), codeOf(reply.getLine()));
    }

    @Test
    void handle_ReplayedRequest_KeepsConnectionOpen() throws GeneralSecurityException {
        SealedRequest request = seal();
        pipeline.handle(request.getLine(), CLIENT_IP);

        HandlerReply reply = pipeline.handle(request.getLine(), CLIENT_IP);

        assertFalse(reply.isCloseAfter());
    }

    private ClientRequestPipeline newPipeline(int capacity) {
        return new ClientRequestPipeline(new RequestOpener(proxyKeys.getPrivate(), cipher),
                new FreshnessGuard(clock, MAX_SKEW_SECONDS, capacity), coreClient, new ResponseSealer(cipher),
                new ErrorReplyFactory(() -> TRACE_ID));
    }

    private static String flipFirstByte(String line, String field) {
        JsonObject json = JsonParser.parseString(line).getAsJsonObject();
        byte[] bytes = Base64.getDecoder().decode(json.get(field).getAsString());
        bytes[0] ^= 1;
        json.addProperty(field, Base64.getEncoder().encodeToString(bytes));

        return json.toString();
    }

    private SealedRequest seal() throws GeneralSecurityException {
        return new RequestSealer(proxyKeys.getPublic(), cipher, clock).seal(BODY);
    }

    private String open(HandlerReply reply, SealedRequest request) throws ChannelException {
        return new ResponseOpener(cipher).open(reply.getLine(), request.getMessageKey());
    }

    private static int codeOf(String json) {
        return JsonParser.parseString(json).getAsJsonObject().get(ErrorReplyFactory.CODE_FIELD).getAsInt();
    }
}
