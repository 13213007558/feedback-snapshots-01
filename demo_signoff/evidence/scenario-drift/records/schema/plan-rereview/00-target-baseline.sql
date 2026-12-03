CREATE TABLE work_orders (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
, source TEXT NOT NULL DEFAULT 'ingest');
CREATE INDEX idx_work_orders_source ON work_orders(source);
