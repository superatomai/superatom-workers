ALTER TABLE "email_campaigns" ADD COLUMN "app_id" uuid;--> statement-breakpoint
ALTER TABLE "email_campaigns" ADD CONSTRAINT "email_campaigns_app_id_apps_id_fk" FOREIGN KEY ("app_id") REFERENCES "public"."apps"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "email_campaigns_app_schedule_idx" ON "email_campaigns" USING btree ("app_id") WHERE "email_campaigns"."parent_id" IS NULL AND "email_campaigns"."schedule" IS NOT NULL;--> statement-breakpoint
CREATE INDEX "email_campaigns_app_idx" ON "email_campaigns" USING btree ("app_id","created_at");