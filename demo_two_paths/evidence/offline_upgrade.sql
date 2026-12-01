BEGIN;

CREATE TABLE alembic_version (
    version_num VARCHAR(32) NOT NULL, 
    CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)
);

-- Running upgrade  -> 0001_accounts

CREATE TABLE accounts (
    id INTEGER NOT NULL, 
    name VARCHAR(80) NOT NULL, 
    PRIMARY KEY (id)
);

CREATE TABLE ledgers (
    id INTEGER NOT NULL, 
    account_id INTEGER NOT NULL, 
    PRIMARY KEY (id)
);

CREATE INDEX ix_ledgers_account_id ON ledgers (account_id);

INSERT INTO alembic_version (version_num) VALUES ('0001_accounts') RETURNING version_num;

COMMIT;

BEGIN;

-- Running upgrade 0001_accounts -> 0002_status

ALTER TABLE accounts ADD COLUMN status VARCHAR(20);

UPDATE alembic_version SET version_num='0002_status' WHERE alembic_version.version_num = '0001_accounts';

COMMIT;

