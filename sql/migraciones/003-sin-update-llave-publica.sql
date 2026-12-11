USE securevault;

REVOKE IF EXISTS UPDATE (llave_publica) ON securevault.usuarios FROM 'securevault_app'@'127.0.0.1';
