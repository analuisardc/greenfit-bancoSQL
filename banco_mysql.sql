-- =============================================================================
-- SCRIPT COMPLETO DO BANCO DE DADOS MySQL
-- Sistema de Gerenciamento de Usuários com Controle de Acesso
-- =============================================================================
-- Compatível com MySQL 8.0+
-- Execução: mysql -u root -p < banco_mysql.sql
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 0. CONFIGURAÇÕES INICIAIS
-- -----------------------------------------------------------------------------
SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
SET FOREIGN_KEY_CHECKS = 0;
SET NAMES utf8mb4;

-- Cria e seleciona o banco de dados
DROP DATABASE IF EXISTS sistema_usuarios;
CREATE DATABASE sistema_usuarios
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE sistema_usuarios;

-- =============================================================================
-- 1. CRIAÇÃO DAS TABELAS
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1.1 grupos_usuarios — grupos e permissões
-- Não usa AUTO_INCREMENT: ID gerado via function customizada (prefixo GRP-)
-- -----------------------------------------------------------------------------
CREATE TABLE grupos_usuarios (
    id            VARCHAR(20)  NOT NULL,
    nome          VARCHAR(100) NOT NULL,
    descricao     TEXT,
    nivel_acesso  TINYINT      NOT NULL DEFAULT 1
                  COMMENT '1=leitura, 2=operador, 3=admin',
    ativo         TINYINT(1)   NOT NULL DEFAULT 1,
    criado_em     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    atualizado_em DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                  ON UPDATE CURRENT_TIMESTAMP,

    CONSTRAINT pk_grupos PRIMARY KEY (id),
    CONSTRAINT uq_grupos_nome UNIQUE (nome),
    CONSTRAINT chk_nivel_acesso CHECK (nivel_acesso BETWEEN 1 AND 3)
) ENGINE=InnoDB COMMENT='Grupos de permissão dos usuários';

-- -----------------------------------------------------------------------------
-- 1.2 usuarios — tabela obrigatória de usuários
-- ID gerado via function customizada (prefixo USR-)
-- -----------------------------------------------------------------------------
CREATE TABLE usuarios (
    id            VARCHAR(20)  NOT NULL,
    grupo_id      VARCHAR(20)  NOT NULL,
    nome          VARCHAR(150) NOT NULL,
    email         VARCHAR(254) NOT NULL,
    senha_hash    VARCHAR(255) NOT NULL,
    ativo         TINYINT(1)   NOT NULL DEFAULT 1,
    ultimo_login  DATETIME,
    criado_em     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    atualizado_em DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                  ON UPDATE CURRENT_TIMESTAMP,

    CONSTRAINT pk_usuarios   PRIMARY KEY (id),
    CONSTRAINT uq_email      UNIQUE (email),
    CONSTRAINT fk_grupo      FOREIGN KEY (grupo_id)
                             REFERENCES grupos_usuarios(id)
                             ON UPDATE CASCADE
                             ON DELETE RESTRICT
) ENGINE=InnoDB COMMENT='Usuários do sistema';

-- -----------------------------------------------------------------------------
-- 1.3 log_usuarios — auditoria automática de alterações (alimentado por trigger)
-- Usa AUTO_INCREMENT porque é uma tabela de log sequencial,
-- onde a ordem de inserção é o próprio dado relevante.
-- -----------------------------------------------------------------------------
CREATE TABLE log_usuarios (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    usuario_id    VARCHAR(20)  NOT NULL,
    acao          VARCHAR(20)  NOT NULL COMMENT 'INSERT | UPDATE | DELETE',
    campo_alterado VARCHAR(100),
    valor_anterior TEXT,
    valor_novo    TEXT,
    executado_em  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    executado_por VARCHAR(100) NOT NULL DEFAULT (CURRENT_USER()),

    CONSTRAINT pk_log PRIMARY KEY (id),
    INDEX idx_log_usuario_id (usuario_id),
    INDEX idx_log_executado_em (executado_em)
) ENGINE=InnoDB COMMENT='Log de auditoria das operações em usuarios';

-- -----------------------------------------------------------------------------
-- 1.4 sessoes — controle de sessões ativas dos usuários
-- -----------------------------------------------------------------------------
CREATE TABLE sessoes (
    token         VARCHAR(64)  NOT NULL,
    usuario_id    VARCHAR(20)  NOT NULL,
    ip            VARCHAR(45),
    criado_em     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expira_em     DATETIME     NOT NULL,

    CONSTRAINT pk_sessoes  PRIMARY KEY (token),
    CONSTRAINT fk_sessao_usuario FOREIGN KEY (usuario_id)
                                 REFERENCES usuarios(id)
                                 ON DELETE CASCADE,
    INDEX idx_sessoes_expira (expira_em)
) ENGINE=InnoDB COMMENT='Sessões ativas dos usuários';

-- =============================================================================
-- 2. ÍNDICES
-- =============================================================================
-- Justificativa: os campos abaixo são usados nas cláusulas WHERE e JOIN
-- mais frequentes da aplicação. Índices reduzem varreduras completas (full scan)
-- e aceleram consultas de login, listagem por grupo e filtros de status.

-- Buscas de usuário por e-mail (login)
CREATE INDEX idx_usuarios_email      ON usuarios (email);

-- Filtro de usuários ativos (tela de listagem)
CREATE INDEX idx_usuarios_ativo      ON usuarios (ativo);

-- Join frequente usuarios ↔ grupos
CREATE INDEX idx_usuarios_grupo_id   ON usuarios (grupo_id);

-- Busca de grupos por nível de acesso (filtro de permissão)
CREATE INDEX idx_grupos_nivel_acesso ON grupos_usuarios (nivel_acesso);

-- Grupos ativos (exibição em dropdowns)
CREATE INDEX idx_grupos_ativo        ON grupos_usuarios (ativo);

-- =============================================================================
-- 3. FUNCTIONS
-- =============================================================================

DELIMITER $$

-- -----------------------------------------------------------------------------
-- 3.1 fn_gerar_id_grupo()
-- Gera IDs no formato GRP-YYYYMMDD-XXXX (ex: GRP-20250615-0042)
-- Garante unicidade dentro do dia consultando a tabela.
-- Justificativa: IDs legíveis facilitam depuração e suporte; o prefixo
-- distingue imediatamente o tipo de entidade sem JOIN extra.
-- -----------------------------------------------------------------------------
CREATE FUNCTION fn_gerar_id_grupo()
RETURNS VARCHAR(20)
READS SQL DATA
DETERMINISTIC
BEGIN
    DECLARE v_data    CHAR(8)     DEFAULT DATE_FORMAT(NOW(), '%Y%m%d');
    DECLARE v_seq     INT         DEFAULT 1;
    DECLARE v_novo_id VARCHAR(20);

    -- Encontra o próximo número sequencial para hoje
    SELECT IFNULL(
        MAX(CAST(SUBSTRING_INDEX(id, '-', -1) AS UNSIGNED)), 0
    ) + 1
    INTO v_seq
    FROM grupos_usuarios
    WHERE id LIKE CONCAT('GRP-', v_data, '-%');

    SET v_novo_id = CONCAT('GRP-', v_data, '-', LPAD(v_seq, 4, '0'));
    RETURN v_novo_id;
END$$

-- -----------------------------------------------------------------------------
-- 3.2 fn_gerar_id_usuario()
-- Gera IDs no formato USR-YYYYMMDD-XXXX (ex: USR-20250615-0001)
-- Mesma lógica de fn_gerar_id_grupo, mas para a tabela usuarios.
-- -----------------------------------------------------------------------------
CREATE FUNCTION fn_gerar_id_usuario()
RETURNS VARCHAR(20)
READS SQL DATA
DETERMINISTIC
BEGIN
    DECLARE v_data    CHAR(8)     DEFAULT DATE_FORMAT(NOW(), '%Y%m%d');
    DECLARE v_seq     INT         DEFAULT 1;
    DECLARE v_novo_id VARCHAR(20);

    SELECT IFNULL(
        MAX(CAST(SUBSTRING_INDEX(id, '-', -1) AS UNSIGNED)), 0
    ) + 1
    INTO v_seq
    FROM usuarios
    WHERE id LIKE CONCAT('USR-', v_data, '-%');

    SET v_novo_id = CONCAT('USR-', v_data, '-', LPAD(v_seq, 4, '0'));
    RETURN v_novo_id;
END$$

-- -----------------------------------------------------------------------------
-- 3.3 fn_usuario_ativo(p_id)
-- Retorna 1 se o usuário existe e está ativo, 0 caso contrário.
-- Justificativa: centraliza a verificação de status em um único ponto,
-- reutilizável em procedures, triggers e queries da aplicação.
-- -----------------------------------------------------------------------------
CREATE FUNCTION fn_usuario_ativo(p_id VARCHAR(20))
RETURNS TINYINT(1)
READS SQL DATA
DETERMINISTIC
BEGIN
    DECLARE v_ativo TINYINT(1) DEFAULT 0;

    SELECT ativo INTO v_ativo
    FROM usuarios
    WHERE id = p_id
    LIMIT 1;

    RETURN IFNULL(v_ativo, 0);
END$$

DELIMITER ;

-- =============================================================================
-- 4. PROCEDURES
-- =============================================================================

DELIMITER $$

-- -----------------------------------------------------------------------------
-- 4.1 sp_criar_usuario(nome, email, senha_hash, grupo_id)
-- Cria um novo usuário usando o ID gerado pela function customizada.
-- Valida duplicidade de e-mail antes de inserir.
-- Justificativa: encapsula a lógica de criação (geração de ID + validação)
-- em um único ponto, protegendo a aplicação de inserções inconsistentes.
-- -----------------------------------------------------------------------------
CREATE PROCEDURE sp_criar_usuario(
    IN  p_nome       VARCHAR(150),
    IN  p_email      VARCHAR(254),
    IN  p_senha_hash VARCHAR(255),
    IN  p_grupo_id   VARCHAR(20),
    OUT p_novo_id    VARCHAR(20),
    OUT p_mensagem   VARCHAR(255)
)
BEGIN
    DECLARE v_existe INT DEFAULT 0;

    -- Verifica e-mail duplicado
    SELECT COUNT(*) INTO v_existe
    FROM usuarios
    WHERE email = p_email;

    IF v_existe > 0 THEN
        SET p_novo_id  = NULL;
        SET p_mensagem = 'E-mail já cadastrado no sistema.';
    ELSE
        SET p_novo_id = fn_gerar_id_usuario();

        INSERT INTO usuarios (id, grupo_id, nome, email, senha_hash)
        VALUES (p_novo_id, p_grupo_id, p_nome, p_email, p_senha_hash);

        SET p_mensagem = CONCAT('Usuário criado com sucesso. ID: ', p_novo_id);
    END IF;
END$$

-- -----------------------------------------------------------------------------
-- 4.2 sp_buscar_por_grupo(p_grupo_id, p_apenas_ativos)
-- Lista usuários de um grupo, com opção de filtrar apenas os ativos.
-- Justificativa: query parametrizada reutilizável, evita SQL dinâmico
-- na camada de aplicação e centraliza a lógica de filtro.
-- -----------------------------------------------------------------------------
CREATE PROCEDURE sp_buscar_por_grupo(
    IN p_grupo_id      VARCHAR(20),
    IN p_apenas_ativos TINYINT(1)
)
BEGIN
    SELECT
        u.id,
        u.nome,
        u.email,
        u.ativo,
        u.ultimo_login,
        u.criado_em,
        g.nome  AS grupo_nome,
        g.nivel_acesso
    FROM usuarios u
    INNER JOIN grupos_usuarios g ON g.id = u.grupo_id
    WHERE u.grupo_id = p_grupo_id
      AND (p_apenas_ativos = 0 OR u.ativo = 1)
    ORDER BY u.nome;
END$$

-- -----------------------------------------------------------------------------
-- 4.3 sp_desativar_usuario(p_id)
-- Desativa um usuário (soft delete) e invalida suas sessões.
-- Justificativa: agrupa as duas operações (desativar + limpar sessões)
-- em uma transação atômica, garantindo consistência.
-- -----------------------------------------------------------------------------
CREATE PROCEDURE sp_desativar_usuario(
    IN  p_id       VARCHAR(20),
    OUT p_sucesso  TINYINT(1),
    OUT p_mensagem VARCHAR(255)
)
BEGIN
    DECLARE v_existe INT DEFAULT 0;

    SELECT COUNT(*) INTO v_existe FROM usuarios WHERE id = p_id;

    IF v_existe = 0 THEN
        SET p_sucesso  = 0;
        SET p_mensagem = 'Usuário não encontrado.';
    ELSE
        START TRANSACTION;
            UPDATE usuarios SET ativo = 0 WHERE id = p_id;
            DELETE FROM sessoes WHERE usuario_id = p_id;
        COMMIT;

        SET p_sucesso  = 1;
        SET p_mensagem = CONCAT('Usuário ', p_id, ' desativado e sessões encerradas.');
    END IF;
END$$

DELIMITER ;

-- =============================================================================
-- 5. TRIGGERS
-- =============================================================================

DELIMITER $$

-- -----------------------------------------------------------------------------
-- 5.1 trg_usuarios_after_insert
-- Registra no log toda nova inserção em usuarios.
-- Justificativa: rastrear a criação de contas é requisito de auditoria;
-- o trigger garante que nenhuma inserção escape do log,
-- independentemente de qual camada (app, procedure ou DBA) fez a operação.
-- -----------------------------------------------------------------------------
CREATE TRIGGER trg_usuarios_after_insert
AFTER INSERT ON usuarios
FOR EACH ROW
BEGIN
    INSERT INTO log_usuarios (usuario_id, acao, campo_alterado, valor_anterior, valor_novo)
    VALUES (NEW.id, 'INSERT', 'registro_completo', NULL,
            CONCAT('nome=', NEW.nome, '; email=', NEW.email,
                   '; grupo_id=', NEW.grupo_id));
END$$

-- -----------------------------------------------------------------------------
-- 5.2 trg_usuarios_after_update
-- Registra no log cada campo alterado em usuarios.
-- Campos de controle interno (atualizado_em) são ignorados.
-- Justificativa: permite rastrear exatamente o que mudou, quando e por quem,
-- sem precisar comparar snapshots na aplicação.
-- -----------------------------------------------------------------------------
CREATE TRIGGER trg_usuarios_after_update
AFTER UPDATE ON usuarios
FOR EACH ROW
BEGIN
    -- nome
    IF OLD.nome <> NEW.nome THEN
        INSERT INTO log_usuarios (usuario_id, acao, campo_alterado, valor_anterior, valor_novo)
        VALUES (NEW.id, 'UPDATE', 'nome', OLD.nome, NEW.nome);
    END IF;

    -- email
    IF OLD.email <> NEW.email THEN
        INSERT INTO log_usuarios (usuario_id, acao, campo_alterado, valor_anterior, valor_novo)
        VALUES (NEW.id, 'UPDATE', 'email', OLD.email, NEW.email);
    END IF;

    -- grupo_id
    IF OLD.grupo_id <> NEW.grupo_id THEN
        INSERT INTO log_usuarios (usuario_id, acao, campo_alterado, valor_anterior, valor_novo)
        VALUES (NEW.id, 'UPDATE', 'grupo_id', OLD.grupo_id, NEW.grupo_id);
    END IF;

    -- ativo (desativação / reativação)
    IF OLD.ativo <> NEW.ativo THEN
        INSERT INTO log_usuarios (usuario_id, acao, campo_alterado, valor_anterior, valor_novo)
        VALUES (NEW.id, 'UPDATE', 'ativo',
                IF(OLD.ativo, 'ativo', 'inativo'),
                IF(NEW.ativo, 'ativo', 'inativo'));
    END IF;
END$$

-- -----------------------------------------------------------------------------
-- 5.3 trg_usuarios_before_insert — validação de e-mail
-- Impede a inserção de e-mails em formato inválido (sem @ e sem ponto).
-- Justificativa: validação na camada de banco é a última linha de defesa;
-- garante integridade mesmo que a aplicação falhe na validação.
-- -----------------------------------------------------------------------------
CREATE TRIGGER trg_usuarios_before_insert
BEFORE INSERT ON usuarios
FOR EACH ROW
BEGIN
    IF NEW.email NOT REGEXP '^[^@]+@[^@]+\.[^@]+$' THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'E-mail inválido: formato não permitido.';
    END IF;
END$$

DELIMITER ;

-- =============================================================================
-- 6. VIEWS
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 6.1 vw_usuarios_com_grupos
-- Une usuarios e grupos_usuarios, expondo apenas campos necessários para a UI.
-- Justificativa: a aplicação precisa frequentemente exibir nome do grupo
-- junto com os dados do usuário; a view elimina o JOIN repetitivo no código
-- da aplicação e permite restringir colunas sensíveis (ex: senha_hash).
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW vw_usuarios_com_grupos AS
SELECT
    u.id                            AS usuario_id,
    u.nome                          AS nome,
    u.email                         AS email,
    u.ativo                         AS ativo,
    u.ultimo_login                  AS ultimo_login,
    u.criado_em                     AS criado_em,
    g.id                            AS grupo_id,
    g.nome                          AS grupo_nome,
    g.nivel_acesso                  AS nivel_acesso,
    CASE g.nivel_acesso
        WHEN 1 THEN 'Leitura'
        WHEN 2 THEN 'Operador'
        WHEN 3 THEN 'Administrador'
        ELSE 'Desconhecido'
    END                             AS nivel_descricao
FROM usuarios u
INNER JOIN grupos_usuarios g ON g.id = u.grupo_id;

-- -----------------------------------------------------------------------------
-- 6.2 vw_relatorio_acesso
-- Relatório consolidado: quantidade de usuários por grupo,
-- últimos acessos e usuários inativos. Usado na tela de administração.
-- Justificativa: agrega métricas que seriam queries complexas se feitas
-- diretamente; permite ao frontend consumir um único endpoint simples.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW vw_relatorio_acesso AS
SELECT
    g.id                            AS grupo_id,
    g.nome                          AS grupo_nome,
    g.nivel_acesso                  AS nivel_acesso,
    COUNT(u.id)                     AS total_usuarios,
    SUM(CASE WHEN u.ativo = 1 THEN 1 ELSE 0 END)  AS usuarios_ativos,
    SUM(CASE WHEN u.ativo = 0 THEN 1 ELSE 0 END)  AS usuarios_inativos,
    MAX(u.ultimo_login)             AS ultimo_login_grupo,
    MIN(u.criado_em)                AS primeiro_usuario_criado,
    MAX(u.criado_em)                AS ultimo_usuario_criado
FROM grupos_usuarios g
LEFT JOIN usuarios u ON u.grupo_id = g.id
GROUP BY g.id, g.nome, g.nivel_acesso
ORDER BY g.nivel_acesso DESC, g.nome;

-- -----------------------------------------------------------------------------
-- 6.3 vw_log_auditoria (bonus)
-- Join de log_usuarios com usuarios para exibir nomes legíveis.
-- Justificativa: facilita a tela de auditoria sem JOIN no frontend.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW vw_log_auditoria AS
SELECT
    l.id                AS log_id,
    l.acao              AS acao,
    l.campo_alterado    AS campo,
    l.valor_anterior    AS de,
    l.valor_novo        AS para,
    l.executado_em      AS quando,
    l.executado_por     AS usuario_db,
    u.nome              AS usuario_nome,
    u.email             AS usuario_email
FROM log_usuarios l
LEFT JOIN usuarios u ON u.id = l.usuario_id
ORDER BY l.executado_em DESC;

-- =============================================================================
-- 7. USUÁRIOS MYSQL E CONTROLE DE ACESSO
-- =============================================================================
-- Nenhum acesso via root.
-- Três perfis com privilégios progressivos:
--   app_leitura  → SELECT em views e tabelas (relatórios / consultas públicas)
--   app_usuario  → SELECT + INSERT + UPDATE (operações normais da aplicação)
--   app_admin    → todos os privilégios no banco (manutenção, DDL se necessário)
-- Justificativa: princípio do menor privilégio — a aplicação web usa
-- app_usuario e jamais consegue dropar tabelas; app_leitura serve dashboards
-- e integrações de BI somente leitura; app_admin é usado apenas pelo DBA.
-- -----------------------------------------------------------------------------

-- Remove usuários se já existirem (idempotência do script)
DROP USER IF EXISTS 'app_leitura'@'localhost';
DROP USER IF EXISTS 'app_usuario'@'localhost';
DROP USER IF EXISTS 'app_admin'@'localhost';

-- Perfil 1: somente leitura (dashboards, BI, integrações externas)
CREATE USER 'app_leitura'@'localhost'
    IDENTIFIED BY 'Leitura@2025!';

GRANT SELECT ON sistema_usuarios.vw_usuarios_com_grupos  TO 'app_leitura'@'localhost';
GRANT SELECT ON sistema_usuarios.vw_relatorio_acesso     TO 'app_leitura'@'localhost';
GRANT SELECT ON sistema_usuarios.vw_log_auditoria        TO 'app_leitura'@'localhost';
GRANT SELECT ON sistema_usuarios.grupos_usuarios         TO 'app_leitura'@'localhost';

-- Perfil 2: aplicação web (operações normais)
CREATE USER 'app_usuario'@'localhost'
    IDENTIFIED BY 'AppUser@2025!';

GRANT SELECT, INSERT, UPDATE ON sistema_usuarios.usuarios         TO 'app_usuario'@'localhost';
GRANT SELECT, INSERT, UPDATE ON sistema_usuarios.grupos_usuarios  TO 'app_usuario'@'localhost';
GRANT SELECT, INSERT, DELETE ON sistema_usuarios.sessoes          TO 'app_usuario'@'localhost';
GRANT SELECT                 ON sistema_usuarios.log_usuarios     TO 'app_usuario'@'localhost';
GRANT SELECT                 ON sistema_usuarios.vw_usuarios_com_grupos TO 'app_usuario'@'localhost';
GRANT SELECT                 ON sistema_usuarios.vw_relatorio_acesso    TO 'app_usuario'@'localhost';
GRANT SELECT                 ON sistema_usuarios.vw_log_auditoria       TO 'app_usuario'@'localhost';
GRANT EXECUTE                ON sistema_usuarios.*                TO 'app_usuario'@'localhost';

-- Perfil 3: administrador do banco (DBA, manutenção)
CREATE USER 'app_admin'@'localhost'
    IDENTIFIED BY 'Admin@Seguro2025!';

GRANT ALL PRIVILEGES ON sistema_usuarios.* TO 'app_admin'@'localhost';

FLUSH PRIVILEGES;

-- =============================================================================
-- 8. DADOS INICIAIS (SEED)
-- =============================================================================

-- Grupos iniciais — IDs fixos para seed (não usa a function para evitar
-- dependência de data na inicialização do banco)
INSERT INTO grupos_usuarios (id, nome, descricao, nivel_acesso) VALUES
    ('GRP-00000000-0001', 'Administradores',
     'Acesso total ao sistema', 3),
    ('GRP-00000000-0002', 'Operadores',
     'Podem criar e editar registros', 2),
    ('GRP-00000000-0003', 'Visitantes',
     'Apenas leitura de dados públicos', 1);

-- Usuário administrador inicial
-- Senha: Admin@123 (em produção, substituir pelo hash real bcrypt/argon2)
INSERT INTO usuarios (id, grupo_id, nome, email, senha_hash) VALUES
    ('USR-00000000-0001',
     'GRP-00000000-0001',
     'Administrador do Sistema',
     'admin@sistema.com',
     '$2b$12$PlaceholderHashBcryptAdminSenhaSegura');

-- =============================================================================
-- 9. EXEMPLOS DE USO
-- =============================================================================

-- Criar um novo usuário via procedure:
-- CALL sp_criar_usuario(
--     'João Silva',
--     'joao@email.com',
--     '$2b$12$hashGeradoPeloBackend',
--     'GRP-00000000-0002',
--     @novo_id,
--     @msg
-- );
-- SELECT @novo_id, @msg;

-- Buscar todos os usuários ativos de um grupo:
-- CALL sp_buscar_por_grupo('GRP-00000000-0002', 1);

-- Verificar relatório de acesso:
-- SELECT * FROM vw_relatorio_acesso;

-- Ver log de auditoria:
-- SELECT * FROM vw_log_auditoria LIMIT 50;

-- Desativar um usuário:
-- CALL sp_desativar_usuario('USR-00000000-0001', @ok, @msg);
-- SELECT @ok, @msg;

-- Gerar IDs manualmente (útil para testes):
-- SELECT fn_gerar_id_usuario() AS proximo_id_usuario;
-- SELECT fn_gerar_id_grupo()   AS proximo_id_grupo;

-- =============================================================================
-- FIM DO SCRIPT
-- =============================================================================
SET FOREIGN_KEY_CHECKS = 1;
