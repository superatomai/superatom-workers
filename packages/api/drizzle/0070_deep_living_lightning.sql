ALTER TABLE "projects" ADD COLUMN "access_seq" bigint DEFAULT 0 NOT NULL;--> statement-breakpoint
-- +1 to the project's access_seq on any change to its objects, shares or restrictions (ENGINE-ACCESS-PLAN.md).
CREATE OR REPLACE FUNCTION bump_access_seq() RETURNS trigger AS $$
DECLARE pid uuid;
BEGIN
  IF TG_TABLE_NAME = 'objects' THEN
    pid := COALESCE(NEW.project_id, OLD.project_id);
  ELSE
    SELECT project_id INTO pid FROM objects WHERE id = COALESCE(NEW.object_id, OLD.object_id);
  END IF;
  IF pid IS NOT NULL THEN
    UPDATE projects SET access_seq = access_seq + 1 WHERE id = pid;
  END IF;
  RETURN NULL;
END $$ LANGUAGE plpgsql;--> statement-breakpoint
CREATE TRIGGER objects_access_seq AFTER INSERT OR UPDATE OR DELETE ON objects
  FOR EACH ROW EXECUTE FUNCTION bump_access_seq();--> statement-breakpoint
CREATE TRIGGER object_grants_access_seq AFTER INSERT OR UPDATE OR DELETE ON object_grants
  FOR EACH ROW EXECUTE FUNCTION bump_access_seq();--> statement-breakpoint
CREATE TRIGGER object_denials_access_seq AFTER INSERT OR UPDATE OR DELETE ON object_denials
  FOR EACH ROW EXECUTE FUNCTION bump_access_seq();