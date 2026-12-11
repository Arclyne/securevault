USE securevault;

DROP PROCEDURE IF EXISTS migracion_002;

DELIMITER //
CREATE PROCEDURE migracion_002()
BEGIN
    DECLARE columnas_viejas BOOLEAN DEFAULT EXISTS (
        SELECT 1 FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = 'securevault' AND TABLE_NAME = 'ordenes' AND COLUMN_NAME = 'documento_cifrado');
    IF columnas_viejas AND EXISTS (SELECT 1 FROM ordenes) THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Hay ordenes guardadas: la 002 borraria sus documentos. Recargar securevault.sql.';
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.TABLE_CONSTRAINTS
               WHERE CONSTRAINT_SCHEMA = 'securevault' AND TABLE_NAME = 'ordenes'
                 AND CONSTRAINT_NAME = 'ck_ordenes_documento_hash') THEN
        ALTER TABLE ordenes DROP CHECK ck_ordenes_documento_hash;
    END IF;
    IF columnas_viejas THEN
        ALTER TABLE ordenes
            DROP COLUMN documento_nombre_cifrado,
            DROP COLUMN documento_hash,
            DROP COLUMN documento_cifrado;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.TABLE_CONSTRAINTS
                   WHERE CONSTRAINT_SCHEMA = 'securevault' AND TABLE_NAME = 'ordenes'
                     AND CONSTRAINT_NAME = 'ck_ordenes_folio') THEN
        ALTER TABLE ordenes
            ADD CONSTRAINT ck_ordenes_folio CHECK (REGEXP_LIKE(folio, '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', 'c'));
    END IF;
END //
DELIMITER ;

CALL migracion_002();
DROP PROCEDURE migracion_002;

CREATE TABLE IF NOT EXISTS orden_documentos (
    orden_id BIGINT UNSIGNED NOT NULL,
    indice TINYINT UNSIGNED NOT NULL,
    nombre_cifrado VARBINARY(512) NOT NULL,
    hash CHAR(64) NOT NULL,
    contenido_cifrado MEDIUMBLOB NOT NULL,
    PRIMARY KEY (orden_id, indice),
    CONSTRAINT fk_orden_documentos_orden FOREIGN KEY (orden_id) REFERENCES ordenes (id),
    CONSTRAINT ck_orden_documentos_indice CHECK (indice BETWEEN 1 AND 3),
    CONSTRAINT ck_orden_documentos_hash CHECK (REGEXP_LIKE(hash, '^[0-9a-f]{64}$', 'c'))
) ENGINE=InnoDB;

GRANT SELECT, INSERT ON securevault.orden_documentos TO 'securevault_app'@'127.0.0.1';
