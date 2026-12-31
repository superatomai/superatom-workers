CREATE TYPE "public"."project_environment" AS ENUM('prod', 'dev');--> statement-breakpoint
ALTER TABLE "projects" ADD COLUMN "environment" "project_environment";