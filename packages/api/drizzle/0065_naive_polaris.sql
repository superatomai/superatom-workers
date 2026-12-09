CREATE TABLE "project_ai_keys" (
	"project_id" uuid PRIMARY KEY NOT NULL,
	"key_enc" text NOT NULL,
	"key_last4" varchar(4) NOT NULL,
	"set_by" varchar(255),
	"set_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "project_ai_keys" ADD CONSTRAINT "project_ai_keys_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;