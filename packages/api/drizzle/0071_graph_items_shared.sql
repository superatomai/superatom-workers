-- Once (ENGINE-ACCESS-PLAN.md): every concept and domain gets its object row (owned by its owner)...
INSERT INTO objects (org_id, project_id, type, ref_id, owner_id, created_by)
SELECT org_id, project_id, 'concept', id::text, owner_id, owner_id FROM concepts WHERE deleted_at IS NULL
UNION ALL
SELECT org_id, project_id, 'domain', id::text, owner_id, owner_id FROM graph_nodes WHERE kind = 'domain' AND deleted_at IS NULL
ON CONFLICT (type, ref_id) DO NOTHING;--> statement-breakpoint
-- ...and is published: shared with its whole project ("can use"), so nobody loses one. People's own concepts stay theirs.
INSERT INTO object_grants (object_id, principal_type, principal_id, actions)
SELECT o.id, 'project', o.project_id, ARRAY['view']
FROM objects o
LEFT JOIN concepts c ON o.type = 'concept' AND c.id::text = o.ref_id
WHERE o.type IN ('concept', 'domain') AND o.project_id IS NOT NULL
  AND (o.type = 'domain' OR c.type IS DISTINCT FROM 'user')
ON CONFLICT (object_id, principal_type, principal_id) DO NOTHING;
