ALTER TABLE "roles" DROP CONSTRAINT "roles_default_project_role_id_roles_id_fk";
--> statement-breakpoint
ALTER TABLE "roles" DROP COLUMN "default_project_role_id";