package mx.uv.fei.securevault.proxy.forwarding;


import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.GeneralSecurityException;

import javax.net.ssl.SSLSocket;


public final class CoreForwarder {

    private final SignedEnvelopeFactory envelopeFactory;
    private final CoreSocketFactory socketFactory;
    private final ResponseLineReader responseReader;

    public CoreForwarder(SignedEnvelopeFactory envelopeFactory, CoreSocketFactory socketFactory,
                         ResponseLineReader responseReader) {
        this.envelopeFactory = envelopeFactory;
        this.socketFactory = socketFactory;
        this.responseReader = responseReader;
    }

    public String forward(String body, String clientIp)
            throws GeneralSecurityException, EnvelopeTooLargeException, IOException {
        byte[] frame = envelopeFactory.createFrame(body, clientIp);
        String response;
        try (SSLSocket socket = socketFactory.open()) {
            OutputStream output = socket.getOutputStream();
            output.write(frame);
            output.flush();
            response = responseReader.read(new BufferedInputStream(socket.getInputStream()));
        }

        return response;
    }
}
