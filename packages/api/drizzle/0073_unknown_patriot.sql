ALTER TABLE "chat_analytics" ADD COLUMN "cost_breakdown" jsonb;--> statement-breakpoint
-- Rows from before the breakdown: their totals as one step, as lib/cost-breakdown.ts makes for an engine that sends none.
UPDATE "chat_analytics" SET "cost_breakdown" = jsonb_build_array(jsonb_build_object(
	'step', CASE "type"::text WHEN 'chat_agent' THEN 'answer_agent' WHEN 'dashboard' THEN 'dashboard_agent'
	                          WHEN 'report' THEN 'report_agent' ELSE "type"::text END,
	'model', "model", 'inputTokens', "input_tokens", 'outputTokens', "output_tokens",
	'costUsd', "cost"::float8, 'cost', 'estimated'))
WHERE "cost_breakdown" IS NULL;
