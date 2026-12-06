--liquibase formatted sql

--changeset damian:001-create-user-credentials
CREATE TABLE user_credentials (
    id            BIGSERIAL    PRIMARY KEY,
    user_id       BIGINT       NOT NULL UNIQUE,
    login         VARCHAR(50)  NOT NULL UNIQUE,
    password_hash VARCHAR(100) NOT NULL,
    role          VARCHAR(20)  NOT NULL
);
--rollback DROP TABLE user_credentials;
