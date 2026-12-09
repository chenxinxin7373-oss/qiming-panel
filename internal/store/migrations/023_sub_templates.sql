-- 023: V3 订阅模板（Clash）(v0.3, ADR-033) — 声明式 Clash 订阅模板：
-- 模板可绑定到套餐、可设一个系统默认；订阅拉取 Clash 时按
-- 套餐模板 → 默认模板 → 内置渲染的顺序选择。
-- templates.format 本轮只支持 'clash'（CHECK 约束兜底），其余
-- 格式（sing-box 等）留作后续；is_default 的唯一性由应用层
-- 保证（set-default 时先清其他行），不在库里加部分唯一索引，
-- 以免旧 SQLite 行为差异。plans.template_id 删模板时不级联：
-- 有套餐引用时 API 层 409 拒绝删除，FK 只是防脏数据的后盾。
CREATE TABLE IF NOT EXISTS templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'clash' CHECK (format = 'clash'),
    content TEXT NOT NULL,
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    created_at DATETIME NOT NULL DEFAULT (datetime('now')),
    updated_at DATETIME NOT NULL DEFAULT (datetime('now'))
);

ALTER TABLE plans ADD COLUMN template_id INTEGER NULL REFERENCES templates(id);

CREATE INDEX IF NOT EXISTS idx_templates_default ON templates(is_default);
CREATE INDEX IF NOT EXISTS idx_plans_template_id ON plans(template_id);
