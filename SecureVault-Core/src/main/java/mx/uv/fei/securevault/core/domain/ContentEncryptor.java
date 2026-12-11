package mx.uv.fei.securevault.core.domain;


import java.security.GeneralSecurityException;


public interface ContentEncryptor {

    byte[] encrypt(byte[] content) throws GeneralSecurityException;
}
