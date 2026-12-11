USE securevault;

ALTER TABLE bitacora_seguridad
    ADD UNIQUE KEY uq_bitacora_hash_anterior (hash_anterior);
