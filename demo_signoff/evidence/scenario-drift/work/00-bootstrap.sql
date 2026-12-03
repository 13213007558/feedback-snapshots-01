-- 场景初始化：目标库初始模式（两项迁移执行前的“当时模式”）
CREATE TABLE work_orders (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);

INSERT INTO work_orders (title, status, created_at) VALUES ('登录页偶发 500', 'open', '2026-12-01T09:15:00+00:00');
INSERT INTO work_orders (title, status, created_at) VALUES ('导出报表超时', 'in_progress', '2026-12-02T14:40:00+00:00');
INSERT INTO work_orders (title, status, created_at) VALUES ('工单列表筛选失效', 'done', '2026-12-03T08:05:00+00:00');
