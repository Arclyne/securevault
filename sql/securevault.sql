DROP DATABASE IF EXISTS securevault;
CREATE DATABASE securevault CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE securevault;

CREATE TABLE roles (
    id TINYINT UNSIGNED NOT NULL,
    nombre VARCHAR(20) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_roles_nombre (nombre)
) ENGINE=InnoDB;

CREATE TABLE usuarios (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    usuario VARCHAR(30) NOT NULL,
    rol_id TINYINT UNSIGNED NOT NULL,
    password_hash VARBINARY(32) NOT NULL,
    password_sal VARBINARY(16) NOT NULL,
    password_iteraciones INT UNSIGNED NOT NULL,
    llave_publica VARBINARY(1024) NULL,
    totp_secreto_cifrado VARBINARY(128) NULL,
    totp_ultimo_paso BIGINT NULL,
    intentos_fallidos INT UNSIGNED NOT NULL DEFAULT 0,
    bloqueado_hasta DATETIME NULL,
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    creado_en DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_usuarios_usuario (usuario),
    CONSTRAINT fk_usuarios_rol FOREIGN KEY (rol_id) REFERENCES roles (id),
    CONSTRAINT ck_usuarios_usuario CHECK (REGEXP_LIKE(usuario, '^[a-z0-9._]{3,30}$', 'c')),
    CONSTRAINT ck_usuarios_iteraciones CHECK (password_iteraciones >= 100000)
) ENGINE=InnoDB;

CREATE TABLE ordenes (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    folio CHAR(36) NOT NULL,
    solicitante_id INT UNSIGNED NOT NULL,
    monto_cifrado VARBINARY(256) NOT NULL,
    beneficiario_cifrado VARBINARY(512) NOT NULL,
    descripcion_cifrada VARBINARY(2048) NOT NULL,
    firma_solicitante VARBINARY(512) NOT NULL,
    fecha_creacion DATETIME(3) NOT NULL,
    estado ENUM('PENDIENTE', 'APROBADA', 'RECHAZADA') NOT NULL DEFAULT 'PENDIENTE',
    autorizador_id INT UNSIGNED NULL,
    firma_autorizador VARBINARY(512) NULL,
    fecha_decision DATETIME(3) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_ordenes_folio (folio),
    KEY ix_ordenes_estado (estado),
    KEY ix_ordenes_solicitante (solicitante_id),
    CONSTRAINT fk_ordenes_solicitante FOREIGN KEY (solicitante_id) REFERENCES usuarios (id),
    CONSTRAINT fk_ordenes_autorizador FOREIGN KEY (autorizador_id) REFERENCES usuarios (id),
    CONSTRAINT ck_ordenes_segregacion CHECK (autorizador_id IS NULL OR autorizador_id <> solicitante_id),
    CONSTRAINT ck_ordenes_decision CHECK (
        (estado = 'PENDIENTE' AND autorizador_id IS NULL AND firma_autorizador IS NULL AND fecha_decision IS NULL)
        OR (estado <> 'PENDIENTE' AND autorizador_id IS NOT NULL AND firma_autorizador IS NOT NULL AND fecha_decision IS NOT NULL)
    ),
    CONSTRAINT ck_ordenes_folio CHECK (REGEXP_LIKE(folio, '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', 'c'))
) ENGINE=InnoDB;

CREATE TABLE orden_documentos (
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

CREATE TABLE tokens_revocados (
    jti CHAR(36) NOT NULL,
    usuario_id INT UNSIGNED NOT NULL,
    expira_en DATETIME NOT NULL,
    revocado_en DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (jti),
    CONSTRAINT fk_tokens_usuario FOREIGN KEY (usuario_id) REFERENCES usuarios (id)
) ENGINE=InnoDB;

CREATE TABLE bitacora_seguridad (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    fecha DATETIME(3) NOT NULL,
    usuario VARCHAR(30) NULL,
    ip_origen VARCHAR(45) NOT NULL,
    accion VARCHAR(40) NOT NULL,
    resultado ENUM('EXITO', 'FALLO', 'RECHAZO') NOT NULL,
    detalle VARCHAR(255) NOT NULL,
    hash_anterior CHAR(64) NOT NULL,
    hash_actual CHAR(64) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_bitacora_hash_actual (hash_actual),
    UNIQUE KEY uq_bitacora_hash_anterior (hash_anterior)
) ENGINE=InnoDB;

INSERT INTO roles (id, nombre) VALUES
    (1, 'OPERADOR'),
    (2, 'AUTORIZADOR'),
    (3, 'AUDITOR');

INSERT INTO usuarios (usuario, rol_id, password_hash, password_sal, password_iteraciones) VALUES
    ('operador1', 1, UNHEX('21151775D985810BA597A8804BDA5E56859F9B23959298D96618174A4D61AD5E'), UNHEX('DD3ABE84C28EF3755A137A40C4085EA4'), 600000),
    ('operador2', 1, UNHEX('833569F3BED77104A3C36182F3713666E67DC164A62A662F6A89C9B0A37BAD8F'), UNHEX('3A056D7EBAE437CF5E854F30BB4CF9EE'), 600000),
    ('autorizador1', 2, UNHEX('5A73B4266CD894773CF60378C7D97726EDF2FA1B5F8FB6A173DF4F0CA1159808'), UNHEX('78C6C98491EA6CF9F9E340ACAFD08367'), 600000),
    ('autorizador2', 2, UNHEX('AF5FEC3A858323712B53C4D8EA35BDF103E862769CCD91237064FB34A2423E42'), UNHEX('262BE3A8FC73D6B991C4C9734A1EB0C3'), 600000),
    ('auditor1', 3, UNHEX('60FC96A7CB625D7A4256094A271F086491235F2FDB3168E58F75F478B13578D8'), UNHEX('53FC9AEDFE9ABC98515585116745A2D1'), 600000);

DROP USER IF EXISTS 'securevault_app'@'localhost';
DROP USER IF EXISTS 'securevault_app'@'127.0.0.1';
CREATE USER 'securevault_app'@'127.0.0.1' IDENTIFIED BY RANDOM PASSWORD REQUIRE SSL;

GRANT SELECT ON securevault.roles TO 'securevault_app'@'127.0.0.1';
GRANT SELECT ON securevault.usuarios TO 'securevault_app'@'127.0.0.1';
GRANT UPDATE (password_hash, password_sal, password_iteraciones, llave_publica, totp_secreto_cifrado, totp_ultimo_paso, intentos_fallidos, bloqueado_hasta) ON securevault.usuarios TO 'securevault_app'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.ordenes TO 'securevault_app'@'127.0.0.1';
GRANT UPDATE (estado, autorizador_id, firma_autorizador, fecha_decision) ON securevault.ordenes TO 'securevault_app'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.orden_documentos TO 'securevault_app'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.tokens_revocados TO 'securevault_app'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.bitacora_seguridad TO 'securevault_app'@'127.0.0.1';
