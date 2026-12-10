CREATE TABLE "project_features" (
	"project_id" uuid NOT NULL,
	"key" varchar(64) NOT NULL,
	"value" jsonb NOT NULL,
	"set_by" varchar(320),
	"set_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "project_features_project_id_key_pk" PRIMARY KEY("project_id","key")
);
--> statement-breakpoint
ALTER TABLE "projects" ADD COLUMN "engine_features" jsonb;--> statement-breakpoint
ALTER TABLE "projects" ADD COLUMN "engine_features_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "project_features" ADD CONSTRAINT "project_features_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;