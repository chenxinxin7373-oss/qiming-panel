-- 021: 套餐计费补强 — 节点倍率 + 方向倍率 + 到期降级 (v0.2, ADR-025).
-- 计费流量 = (上行 + 下行) × 套餐方向倍率 × 入站节点倍率；计费流量
-- 按每次采集增量落库到 traffic_stats.billed_bytes，原始 up/down
-- 保留原值，倍率修改只影响后续增量，历史行永不重算。
--
-- plans.direction_multiplier: 1 = 单向（上下行之和 ×1），2 = 双向（×2）。
-- plans.fallback_plan_id / grace_days: 到期降级目标与宽限期天数
-- （grace_days = 0 表示无宽限期，到期直接停用，不触发降级）。
-- inbounds.billing_multiplier: 节点倍率，0.1–100，默认 1.0。
-- traffic_stats.billed_bytes: 该行（用户，节点，日）已折算的计费流量。
--   历史行按倍率 1 回填（up + down）：迁移前没有倍率概念，×1 是
--   唯一不改写历史的基线；迁移后新写入的行按当时倍率折算。
-- users.original_plan_id / downgraded_at / grace_expires_at: 降级状态。
--   original_plan_id 是到期前套餐（续费时恢复的目标），downgraded_at
--   是降级时刻，grace_expires_at 是宽限期截止（降级时按原套餐
--   grace_days 一次性算出并固化，之后改套餐 grace_days 不改已降级
--   用户的截止时间）。
ALTER TABLE plans ADD COLUMN direction_multiplier REAL NOT NULL DEFAULT 1
    CHECK (direction_multiplier IN (1, 2));
ALTER TABLE plans ADD COLUMN fallback_plan_id INTEGER REFERENCES plans(id);
ALTER TABLE plans ADD COLUMN grace_days INTEGER NOT NULL DEFAULT 0
    CHECK (grace_days >= 0);

ALTER TABLE inbounds ADD COLUMN billing_multiplier REAL NOT NULL DEFAULT 1
    CHECK (billing_multiplier BETWEEN 0.1 AND 100);

ALTER TABLE traffic_stats ADD COLUMN billed_bytes INTEGER NOT NULL DEFAULT 0;
UPDATE traffic_stats SET billed_bytes = up_bytes + down_bytes;

ALTER TABLE users ADD COLUMN original_plan_id INTEGER REFERENCES plans(id);
ALTER TABLE users ADD COLUMN downgraded_at DATETIME;
ALTER TABLE users ADD COLUMN grace_expires_at DATETIME;

CREATE INDEX IF NOT EXISTS idx_users_original_plan ON users(original_plan_id);
