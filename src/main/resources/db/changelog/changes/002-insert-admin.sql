--liquibase formatted sql

--changeset damian:002-insert-admin
INSERT INTO user_credentials (user_id, login, password_hash, role)
VALUES (0, 'admin', '$2a$10$V/xft68IyaQwbjOHMbRvlOaXU0ZbXAz.CRXUP8qXNF8Fj4EOxyYv.', 'ADMIN');
--rollback DELETE FROM user_credentials WHERE login = 'admin';
