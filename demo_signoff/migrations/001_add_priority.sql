-- 短迁移 1/2：工单表新增优先级列（带常量默认值，存量行自动回填）
ALTER TABLE work_orders ADD COLUMN priority TEXT NOT NULL DEFAULT 'normal';
