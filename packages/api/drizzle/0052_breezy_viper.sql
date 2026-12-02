ALTER TABLE "project_members" ADD COLUMN "role_id" uuid;--> statement-breakpoint
ALTER TABLE "roles" ADD COLUMN "default_project_role_id" uuid;--> statement-breakpoint
ALTER TABLE "project_members" ADD CONSTRAINT "project_members_role_id_roles_id_fk" FOREIGN KEY ("role_id") REFERENCES "public"."roles"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "roles" ADD CONSTRAINT "roles_default_project_role_id_roles_id_fk" FOREIGN KEY ("default_project_role_id") REFERENCES "public"."roles"("id") ON DELETE set null ON UPDATE no action;