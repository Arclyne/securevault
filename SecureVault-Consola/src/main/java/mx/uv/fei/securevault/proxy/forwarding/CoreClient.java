package mx.uv.fei.securevault.proxy.forwarding;


import java.io.IOException;
import java.security.GeneralSecurityException;


public interface CoreClient {

    String forward(String body, String clientIp) throws GeneralSecurityException, EnvelopeTooLargeException,
            IOException;
}
