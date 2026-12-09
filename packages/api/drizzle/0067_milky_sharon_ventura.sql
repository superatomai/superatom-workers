ALTER TABLE "project_user_models" ALTER COLUMN "model" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "project_user_models" ADD COLUMN "analytics_model" varchar(100);--> statement-breakpoint
ALTER TABLE "projects" ADD COLUMN "analytics_model" varchar(100);