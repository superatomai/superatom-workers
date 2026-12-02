-- Project roles (PROJECT-ROLES-PLAN.md): what someone may do inside a project now
-- comes from their role in that project, not from their org role.

-- 1. The built-in project roles. Their permissions are in code (lib/project-roles.ts);
--    the rows give them ids that project_members.role_id and roles.default_project_role_id use.
INSERT INTO roles (key, name, description, scope, is_system)
VALUES
  ('project_admin', 'Admin', 'Everything in the project', 'project', true),
  ('project_viewer', 'Viewer', 'Opens the project; sees only what is shared with them', 'project', true)
ON CONFLICT DO NOTHING;
--> statement-breakpoint

-- The permissions that now belong to project roles (lib/permissions.ts, level "project").
CREATE TEMP TABLE project_level (permission varchar(64) PRIMARY KEY);
--> statement-breakpoint
INSERT INTO project_level (permission) VALUES
  ('project.view'), ('project.edit'), ('project.users'),
  ('source.view'), ('source.create'), ('source.edit'), ('source.delete'),
  ('dashboard.view'), ('dashboard.create'), ('dashboard.edit'), ('dashboard.delete'),
  ('report.view'), ('report.create'), ('report.edit'), ('report.delete'),
  ('agent.view'), ('agent.create'), ('agent.edit'), ('agent.delete'),
  ('app.view'), ('app.create'), ('app.edit'), ('app.delete'),
  ('model.view'), ('model.edit'),
  ('design.view'), ('design.edit'),
  ('program.view'), ('program.publish'),
  ('update.view'), ('update.apply'),
  ('feedback.view'), ('feedback.triage');
--> statement-breakpoint

-- 2. Each custom org role holding project permissions gets a project role of the same
--    name (key project_<its key>) holding them.
INSERT INTO roles (org_id, key, name, description, scope, is_system, created_by)
SELECT r.org_id, left('project_' || r.key, 64), r.name, r.description, 'project', false, r.created_by
FROM roles AS r
WHERE r.scope = 'org' AND NOT r.is_system AND r.org_id IS NOT NULL
  AND EXISTS (SELECT 1 FROM role_permissions AS rp JOIN project_level AS pl ON pl.permission = rp.permission WHERE rp.role_id = r.id)
ON CONFLICT DO NOTHING;
--> statement-breakpoint

INSERT INTO role_permissions (role_id, permission)
SELECT p.id, rp.permission
FROM roles AS r
JOIN roles AS p ON p.org_id = r.org_id AND p.scope = 'project' AND p.key = left('project_' || r.key, 64)
JOIN role_permissions AS rp ON rp.role_id = r.id
JOIN project_level AS pl ON pl.permission = rp.permission
WHERE r.scope = 'org' AND NOT r.is_system
ON CONFLICT DO NOTHING;
--> statement-breakpoint

-- 3. That project role becomes the org role's default, so its holders keep exactly
--    the access they had, in every project they reach.
UPDATE roles AS r
SET default_project_role_id = p.id
FROM roles AS p
WHERE r.scope = 'org' AND NOT r.is_system AND r.org_id IS NOT NULL
  AND p.org_id = r.org_id AND p.scope = 'project' AND p.key = left('project_' || r.key, 64);
--> statement-breakpoint

-- 4. The org role no longer holds project permissions (the code ignores them there).
DELETE FROM role_permissions AS rp
USING roles AS r, project_level AS pl
WHERE rp.role_id = r.id AND r.scope = 'org' AND rp.permission = pl.permission;
--> statement-breakpoint

DROP TABLE project_level;
