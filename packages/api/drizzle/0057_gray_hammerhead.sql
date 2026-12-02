DROP INDEX "roles_org_key_idx";--> statement-breakpoint
ALTER TABLE "roles" ADD COLUMN "project_id" uuid;--> statement-breakpoint
ALTER TABLE "roles" ADD CONSTRAINT "roles_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "roles_project_key_idx" ON "roles" USING btree ("project_id","key") WHERE "roles"."project_id" IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "roles_org_key_idx" ON "roles" USING btree ("org_id","key") WHERE "roles"."project_id" IS NULL;