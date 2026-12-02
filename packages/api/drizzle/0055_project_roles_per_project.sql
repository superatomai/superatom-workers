-- Roles per project (PROJECT-ROLES-PLAN.md): a custom project role belongs to one
-- project (roles.project_id). 0053 made org-wide custom project roles (project_id
-- empty); each becomes a role of every project where someone uses it, and those
-- people keep exactly the access they had. Built-in project roles are untouched.

-- Where each org-wide custom project role is used: by whom, in which project.
CREATE TEMP TABLE role_uses (role_id uuid, project_id uuid, user_id uuid);
--> statement-breakpoint

-- 1a. Its holders through their org role's default: every project they reach,
--     unless that project already gives them another role.
INSERT INTO role_uses (role_id, project_id, user_id)
SELECT r.id, p.id, u.id
FROM roles AS r
JOIN roles AS o ON o.default_project_role_id = r.id
JOIN users AS u ON u.role_id = o.id AND u.is_active
JOIN projects AS p ON p.org_id = r.org_id
WHERE r.scope = 'project' AND NOT r.is_system AND r.org_id IS NOT NULL AND r.project_id IS NULL
  AND (u.project_scope <> 'selected'
       OR EXISTS (SELECT 1 FROM project_members AS pm WHERE pm.project_id = p.id AND pm.user_id = u.id))
  AND NOT EXISTS (SELECT 1 FROM project_members AS pm
                  WHERE pm.project_id = p.id AND pm.user_id = u.id AND pm.role_id IS NOT NULL AND pm.role_id <> r.id);
--> statement-breakpoint

-- 1b. Anyone a project gives it to directly.
INSERT INTO role_uses (role_id, project_id, user_id)
SELECT pm.role_id, pm.project_id, pm.user_id
FROM project_members AS pm
JOIN roles AS r ON r.id = pm.role_id
WHERE r.scope = 'project' AND NOT r.is_system AND r.org_id IS NOT NULL AND r.project_id IS NULL;
--> statement-breakpoint

-- 2. A copy of the role in each of those projects, with the same permissions.
--    Its key drops 0053's "project_" prefix: names are unique within a project now.
INSERT INTO roles (org_id, project_id, key, name, description, scope, is_system, created_by)
SELECT DISTINCT r.org_id, ru.project_id, regexp_replace(r.key, '^project_', ''), r.name, r.description, 'project', false, r.created_by
FROM role_uses AS ru
JOIN roles AS r ON r.id = ru.role_id
ON CONFLICT DO NOTHING;
--> statement-breakpoint

INSERT INTO role_permissions (role_id, permission)
SELECT DISTINCT copy.id, rp.permission
FROM role_uses AS ru
JOIN roles AS r ON r.id = ru.role_id
JOIN roles AS copy ON copy.project_id = ru.project_id AND copy.key = regexp_replace(r.key, '^project_', '') AND copy.scope = 'project'
JOIN role_permissions AS rp ON rp.role_id = r.id
ON CONFLICT DO NOTHING;
--> statement-breakpoint

-- 3. Each person gets the copy in that project.
INSERT INTO project_members (project_id, user_id, role_id)
SELECT DISTINCT ru.project_id, ru.user_id, copy.id
FROM role_uses AS ru
JOIN roles AS r ON r.id = ru.role_id
JOIN roles AS copy ON copy.project_id = ru.project_id AND copy.key = regexp_replace(r.key, '^project_', '') AND copy.scope = 'project'
ON CONFLICT (project_id, user_id) DO UPDATE SET role_id = excluded.role_id;
--> statement-breakpoint

-- 4. An org role's default is a built-in project role now; one that pointed at an
--    org-wide custom role has none (its holders got the copies above).
UPDATE roles SET default_project_role_id = NULL
WHERE default_project_role_id IN (
  SELECT id FROM roles WHERE scope = 'project' AND NOT is_system AND org_id IS NOT NULL AND project_id IS NULL
);
--> statement-breakpoint

-- 5. The org-wide custom project roles go.
DELETE FROM roles WHERE scope = 'project' AND NOT is_system AND org_id IS NOT NULL AND project_id IS NULL;
--> statement-breakpoint

DROP TABLE role_uses;
