package mx.uv.fei.securevault.core.protocol;


import java.util.List;


public interface AuditViewer {

    List<AuditRow> latestRows(int limit) throws AuditFailureException;
}
