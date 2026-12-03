CREATE TABLE "user_project_access_configs" (
	"user_id" uuid NOT NULL,
	"project_id" uuid NOT NULL,
	"config" jsonb,
	"updated_by" uuid,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "user_project_access_configs_user_id_project_id_pk" PRIMARY KEY("user_id","project_id")
);
--> statement-breakpoint
ALTER TABLE "user_project_access_configs" ADD CONSTRAINT "user_project_access_configs_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_project_access_configs" ADD CONSTRAINT "user_project_access_configs_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_project_access_configs" ADD CONSTRAINT "user_project_access_configs_updated_by_users_id_fk" FOREIGN KEY ("updated_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "user_project_access_configs_project_idx" ON "user_project_access_configs" USING btree ("project_id");--> statement-breakpoint
-- Access configuration moves from one global value per user (users.config) to
-- one per user per project. Copy each user's global config, exactly as it is,
-- into every project they are part of today: every project in their org for
-- the Owner and anyone on "all projects", their project_members rows for
-- anyone on "selected projects". A project they join later starts with none.
-- users.config is left in place (no longer read).
INSERT INTO "user_project_access_configs" ("user_id", "project_id", "config", "updated_at")
SELECT u."id", p."id", u."config", now()
FROM "users" u
JOIN "projects" p ON p."org_id" = u."org_id"
LEFT JOIN "roles" r ON r."id" = u."role_id"
WHERE u."config" IS NOT NULL
  AND u."config" <> 'null'::jsonb
  AND (
    r."key" = 'owner'
    OR u."project_scope" <> 'selected'
    OR EXISTS (
      SELECT 1 FROM "project_members" pm
      WHERE pm."project_id" = p."id" AND pm."user_id" = u."id"
    )
  )
ON CONFLICT ("user_id", "project_id") DO NOTHING;