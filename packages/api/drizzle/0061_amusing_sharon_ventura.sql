ALTER TABLE "object_grants" ALTER COLUMN "object_role_id" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "object_grants" ADD COLUMN "actions" text[] DEFAULT '{}'::text[] NOT NULL;--> statement-breakpoint
-- Each existing share keeps exactly what its access level gave (never hand-over: the owner's alone).
UPDATE "object_grants" g
SET "actions" = COALESCE(
  (SELECT array_agg(a."action") FROM "object_role_actions" a
   WHERE a."role_id" = g."object_role_id" AND a."action" <> 'handover'),
  '{}'::text[]
)
WHERE g."object_role_id" IS NOT NULL AND g."actions" = '{}'::text[];