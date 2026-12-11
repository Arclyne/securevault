package mx.uv.fei.securevault.proxy.forwarding;


import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.util.concurrent.ScheduledFuture;

import javax.net.ssl.SSLSocket;


public final class CoreForwarder implements CoreClient {

    private final SignedEnvelopeFactory envelopeFactory;
    private final CoreSocketFactory socketFactory;
    private final ResponseLineReader responseReader;
    private final RequestDeadline requestDeadline;

    public CoreForwarder(SignedEnvelopeFactory envelopeFactory, CoreSocketFactory socketFactory,
                         ResponseLineReader responseReader, RequestDeadline requestDeadline) {
        this.envelopeFactory = envelopeFactory;
        this.socketFactory = socketFactory;
        this.responseReader = responseReader;
        this.requestDeadline = requestDeadline;
    }

    @Override
    public String forward(String body, String clientIp)
            throws GeneralSecurityException, EnvelopeTooLargeException, IOException {
        byte[] frame = envelopeFactory.createFrame(body, clientIp);
        String response;
        try (SSLSocket socket = socketFactory.open()) {
            ScheduledFuture<?> deadline = requestDeadline.guard(socket);
            try {
                response = exchange(socket, frame);
            } finally {
                deadline.cancel(false);
            }
        }

        return response;
    }

    private String exchange(SSLSocket socket, byte[] frame) throws IOException {
        OutputStream output = socket.getOutputStream();
        output.write(frame);
        output.flush();

        return responseReader.read(new BufferedInputStream(socket.getInputStream()));
    }
}
