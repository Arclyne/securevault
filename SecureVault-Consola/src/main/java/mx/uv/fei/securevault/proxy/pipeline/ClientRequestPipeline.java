package mx.uv.fei.securevault.proxy.pipeline;


import java.io.IOException;
import java.security.GeneralSecurityException;

import mx.uv.fei.securevault.channel.ChannelException;
import mx.uv.fei.securevault.channel.ChannelMessage;
import mx.uv.fei.securevault.channel.OpenedRequest;
import mx.uv.fei.securevault.channel.RequestOpener;
import mx.uv.fei.securevault.channel.ResponseSealer;
import mx.uv.fei.securevault.proxy.forwarding.CoreClient;
import mx.uv.fei.securevault.proxy.forwarding.EnvelopeTooLargeException;
import mx.uv.fei.securevault.proxy.intake.FreshnessGuard;
import mx.uv.fei.securevault.proxy.intake.FreshnessVerdict;
import mx.uv.fei.securevault.proxy.listener.ClientRequestHandler;
import mx.uv.fei.securevault.proxy.listener.HandlerReply;
import mx.uv.fei.securevault.proxy.listener.ListenerRejection;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class ClientRequestPipeline implements ClientRequestHandler {

    private static final Logger log = LoggerFactory.getLogger(ClientRequestPipeline.class);
    private static final String UNREADABLE_FRAME_LOG = "Frame from {} could not be opened: {}";
    private static final String STALE_MESSAGE_LOG = "Message from {} rejected: {}";
    private static final String CORE_UNREACHABLE_LOG = "Core could not answer a request from {}: {}";
    private static final String TOO_LARGE_LOG = "Request from {} is too large for the Core: {}";
    private static final String SEAL_FAILED_LOG = "Could not seal the response for {}";

    private final RequestOpener opener;
    private final FreshnessGuard freshnessGuard;
    private final CoreClient coreClient;
    private final ResponseSealer sealer;
    private final ErrorReplyFactory errors;

    public ClientRequestPipeline(RequestOpener opener, FreshnessGuard freshnessGuard, CoreClient coreClient,
                                 ResponseSealer sealer, ErrorReplyFactory errors) {
        this.opener = opener;
        this.freshnessGuard = freshnessGuard;
        this.coreClient = coreClient;
        this.sealer = sealer;
        this.errors = errors;
    }

    @Override
    public HandlerReply handle(String line, String clientIp) {
        HandlerReply reply;
        try {
            reply = answer(opener.open(line), clientIp);
        } catch (ChannelException e) {
            log.warn(UNREADABLE_FRAME_LOG, clientIp, e.getMessage());
            reply = HandlerReply.closeAfter(errors.error(ErrorCategory.INTEGRITY));
        }

        return reply;
    }

    @Override
    public String reject(ListenerRejection rejection) {
        ErrorCategory category = ErrorCategory.INTERNAL;
        if (rejection == ListenerRejection.LINE_TOO_LONG) {
            category = ErrorCategory.INVALID_INPUT;
        } else if (rejection == ListenerRejection.INVALID_LINE) {
            category = ErrorCategory.INTEGRITY;
        }

        return errors.error(category);
    }

    private HandlerReply answer(OpenedRequest opened, String clientIp) {
        String responseBody = respond(opened.getMessage(), clientIp);
        HandlerReply reply;
        try {
            reply = HandlerReply.keepOpen(sealer.seal(responseBody, opened.getMessageKey()));
        } catch (GeneralSecurityException e) {
            log.error(SEAL_FAILED_LOG, clientIp, e);
            reply = HandlerReply.closeAfter(errors.error(ErrorCategory.INTERNAL));
        }

        return reply;
    }

    private String respond(ChannelMessage message, String clientIp) {
        FreshnessVerdict verdict = freshnessGuard.check(message);
        String responseBody;
        if (verdict == FreshnessVerdict.FRESH) {
            responseBody = forward(message.getBody(), clientIp);
        } else {
            log.warn(STALE_MESSAGE_LOG, clientIp, verdict);
            responseBody = errors.error(categoryOf(verdict));
        }

        return responseBody;
    }

    private String forward(String body, String clientIp) {
        String responseBody;
        try {
            responseBody = coreClient.forward(body, clientIp);
        } catch (EnvelopeTooLargeException e) {
            log.warn(TOO_LARGE_LOG, clientIp, e.getMessage());
            responseBody = errors.error(ErrorCategory.INVALID_INPUT);
        } catch (IOException | GeneralSecurityException e) {
            log.warn(CORE_UNREACHABLE_LOG, clientIp, e.getMessage());
            responseBody = errors.error(ErrorCategory.INTERNAL);
        }

        return responseBody;
    }

    private static ErrorCategory categoryOf(FreshnessVerdict verdict) {
        ErrorCategory category = ErrorCategory.INTEGRITY;
        if (verdict == FreshnessVerdict.CACHE_FULL) {
            category = ErrorCategory.INTERNAL;
        }

        return category;
    }
}
