-- Personal keys for the `sa` tool (db/schema.ts personKeys). Safe to run more than once.
-- Run by hand on production before the worker that uses it is deployed. The same SQL is migration 0054 on dev (after the permission
-- migrations, whose numbers and times come first), so when the permissions release reaches production that migration finds the table and does nothing.
CREATE TABLE IF NOT EXISTS "person_keys" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"org_id" uuid,
	"name" varchar(120) NOT NULL,
	"key_prefix" varchar(16) NOT NULL,
	"key_hash" varchar(64) NOT NULL,
	"code_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"last_used_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	CONSTRAINT "person_keys_key_hash_unique" UNIQUE("key_hash"),
	CONSTRAINT "person_keys_code_id_unique" UNIQUE("code_id")
);
DO $$ BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'person_keys_user_id_users_id_fk' AND conrelid = to_regclass('person_keys')) THEN
		ALTER TABLE "person_keys" ADD CONSTRAINT "person_keys_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;
	END IF;
	IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'person_keys_org_id_organizations_id_fk' AND conrelid = to_regclass('person_keys')) THEN
		ALTER TABLE "person_keys" ADD CONSTRAINT "person_keys_org_id_organizations_id_fk" FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE set null ON UPDATE no action;
	END IF;
END $$;
CREATE INDEX IF NOT EXISTS "person_keys_user_idx" ON "person_keys" USING btree ("user_id");
