-- Drop the old access levels: the column pointing at object_roles first, then the tables.
-- (Generated order dropped object_roles CASCADE first, which removed the foreign key,
-- so the explicit DROP CONSTRAINT after it failed.)
ALTER TABLE "object_grants" DROP CONSTRAINT IF EXISTS "object_grants_object_role_id_object_roles_id_fk";--> statement-breakpoint
DROP INDEX IF EXISTS "object_grants_role_idx";--> statement-breakpoint
ALTER TABLE "object_grants" DROP COLUMN IF EXISTS "object_role_id";--> statement-breakpoint
DROP TABLE IF EXISTS "object_role_actions";--> statement-breakpoint
DROP TABLE IF EXISTS "object_roles";
