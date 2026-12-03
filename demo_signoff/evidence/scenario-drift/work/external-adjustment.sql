-- 外部来源（接入团队的工单同步服务，非本次签收的迁移脚本）对同一张表的正常调整：
-- 新增数据来源列并建索引。由 sqlite3 CLI 以另一来源身份直接执行。
ALTER TABLE work_orders ADD COLUMN source TEXT NOT NULL DEFAULT 'ingest';
CREATE INDEX idx_work_orders_source ON work_orders(source);
