import { executeQuery } from '../../api-keys/service';
import type { BroadcastMessage, ClientInfo } from '../types';
import { engineIdOf, graphProjectId, isEngine, json, notifyEngines, sendToEngine, splitParts, UUID_RE } from './protocol';
import type { GraphContext } from './types';

// ── Access: who may use what, copied to the engine (ENGINE-ACCESS-PLAN.md) ──
//
// projects.access_seq goes up on every change to the project's objects, shares or
// restrictions (a database trigger). An engine keeps the number it has and gets
// the whole set again when it is behind: the set is small, so no diffs.
//
//   sa-api → DO   POST /access-changed   after a share, restriction or owner change
//   DO → engine   ACCESS_CHANGED         { seq }  a hint: engines also ask on connect
//   engine → DO   ACCESS_PULL            { engineId, haveSeq }
//   DO → engine   ACCESS_IN_SYNC { seq } | ACCESS_SNAPSHOT { seq, part, totalParts, rows }
//   engine → DO   ACCESS_ACK             { engineId, seq }

/** One rule: the owner, a share (allow) or a restriction (deny) on one object. */
export interface AccessRow {
	objectType: string;
	objectRef: string;
	/** owner | user | role | project | org */
	subjectType: string;
	subjectId: string;
	actions: string[];
	effect: 'allow' | 'deny';
}

async function accessSeq(db: string, projectId: string): Promise<number | null> {
	const rows = await executeQuery<{ seq: string }>(db, `SELECT access_seq::text AS seq FROM projects WHERE id = $1::uuid`, [projectId]);
	return rows.length ? Number(rows[0].seq) : null;
}

/** Every rule on the project's objects; the owner may do everything. */
export async function accessRows(db: string, projectId: string): Promise<AccessRow[]> {
	return executeQuery<AccessRow>(
		db,
		`SELECT o.type AS "objectType", o.ref_id AS "objectRef", 'owner' AS "subjectType", o.owner_id::text AS "subjectId",
		        ARRAY['*'] AS actions, 'allow' AS effect
		   FROM objects o WHERE o.project_id = $1::uuid AND o.owner_id IS NOT NULL
		 UNION ALL
		 SELECT o.type, o.ref_id, g.principal_type, g.principal_id::text, g.actions, 'allow'
		   FROM object_grants g JOIN objects o ON o.id = g.object_id WHERE o.project_id = $1::uuid
		 UNION ALL
		 SELECT o.type, o.ref_id, d.principal_type, d.principal_id::text, ARRAY[d.action], 'deny'
		   FROM object_denials d JOIN objects o ON o.id = d.object_id WHERE o.project_id = $1::uuid
		 UNION ALL
		 -- The shared and default domains are always available to everyone (as SA-API's isBuiltIn).
		 SELECT 'domain', n.id::text, 'project', $1::text, ARRAY['view'], 'allow'
		   FROM graph_nodes n
		  WHERE n.project_id = $1::uuid AND n.kind = 'domain' AND n.deleted_at IS NULL
		    AND (COALESCE((n.meta->>'shared')::boolean, false) OR COALESCE((n.meta->>'fallback')::boolean, false)
		         OR lower(n.name) IN ('shared', 'generic'))`,
		[projectId],
	);
}

/** sa-api says the project's access changed; each engine socket gets an ACCESS_CHANGED. */
export async function handleAccessNotice(ctx: GraphContext, request: Request): Promise<Response> {
	if (request.method !== 'POST') return json({ error: 'Method not allowed' }, 405);
	const projectId = ctx.projectId();
	if (!UUID_RE.test(projectId)) return json({ error: 'Invalid project' }, 400);
	const seq = await accessSeq(ctx.env.DATABASE_URL, projectId);
	if (seq === null) return json({ ok: true, sent: 0 });
	return json({ ok: true, sent: notifyEngines(ctx, 'ACCESS_CHANGED', { seq }) });
}

/** ACCESS_PULL — an engine asks for the rules unless it already has this number. */
export async function handleAccessPull(ctx: GraphContext, ws: WebSocket, clientInfo: ClientInfo, msg: BroadcastMessage): Promise<void> {
	if (!isEngine(clientInfo)) {
		ctx.sendError(clientInfo.clientId, 'ACCESS_PULL is only accepted from an engine connection authenticated with the project API key');
		return;
	}
	const projectId = graphProjectId(ctx, clientInfo);
	const p = msg.payload ?? {};
	if (!projectId || !engineIdOf(p)) {
		ctx.sendError(clientInfo.clientId, 'ACCESS_PULL needs a valid project and payload.engineId');
		return;
	}
	const send = (type: string, payload: unknown) => sendToEngine(ws, clientInfo.clientId, type, payload);
	try {
		const seq = await accessSeq(ctx.env.DATABASE_URL, projectId);
		if (seq === null) return;
		if (p.haveSeq === seq) {
			send('ACCESS_IN_SYNC', { projectId, seq });
			return;
		}
		const parts = splitParts(await accessRows(ctx.env.DATABASE_URL, projectId));
		parts.forEach((rows, part) => send('ACCESS_SNAPSHOT', { projectId, seq, part, totalParts: parts.length, rows }));
		console.log(`Broadcaster ${projectId}: ACCESS_SNAPSHOT ${seq} (${parts.flat().length} rules, ${parts.length} part(s))`);
	} catch (error) {
		console.error(`Broadcaster ${ctx.projectId()}: ACCESS_PULL failed:`, error);
		ctx.sendError(clientInfo.clientId, 'Could not read the access rules; the engine will retry');
	}
}

/** ACCESS_ACK — the number an engine's copy is at. Logged; nothing waits on it. */
export function handleAccessAck(ctx: GraphContext, clientInfo: ClientInfo, msg: BroadcastMessage): void {
	if (!isEngine(clientInfo)) return;
	const p = msg.payload ?? {};
	console.log(`Broadcaster ${ctx.projectId()}: engine ${engineIdOf(p) ?? '?'} has access ${p.seq}`);
}
