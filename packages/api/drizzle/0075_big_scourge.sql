CREATE TABLE "login_attempts" (
	"scope" varchar(36) NOT NULL,
	"email" varchar(255) NOT NULL,
	"failures" integer NOT NULL,
	"last_failed_at" timestamp with time zone DEFAULT now() NOT NULL,
	"locked_until" timestamp with time zone,
	CONSTRAINT "login_attempts_scope_email_pk" PRIMARY KEY("scope","email")
);
