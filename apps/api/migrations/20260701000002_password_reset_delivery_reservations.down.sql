-- 20260701000002_password_reset_delivery_reservations.down.sql
DROP INDEX IF EXISTS idx_reservations_user_id;
DROP TABLE IF EXISTS password_reset_delivery_reservations;
