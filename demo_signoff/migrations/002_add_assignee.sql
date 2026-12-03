-- 短迁移 2/2：工单表新增负责人列，并为状态列建索引
ALTER TABLE work_orders ADD COLUMN assignee TEXT;
CREATE INDEX idx_work_orders_status ON work_orders(status);
