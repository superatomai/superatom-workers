/**
 * Files kept in R2 and recorded in the `files` table — registering the ones the
 * chat agent writes, and downloading any of them.
 *
 * Agent output (backend → worker, X-SA-Service-Token):
 *   1. POST /files/register          → record the file (pending), get one presigned PUT URL
 *   2. The backend PUTs the file to R2
 *   3. POST /files/:id/complete      → confirm the object landed; the row becomes ready
 *
 * Download (the signed-in user):
 *   POST /files/:id/download         → a short-lived link that downloads the file
 *
 * Kinds: agent_output (a file the agent hands over, versioned by name in its thread) and
 * chat_answer_data (the rows behind an answer's table or chart, read by the page, never versioned).
 *
 * Housekeeping:
 *   POST /files/thread-delete        → the engine deleted a thread: its files are marked deleted
 *   POST /files/delete               → the engine deleted an answer: the files only it used are marked deleted
 *   GET  /files/usage                → bytes and files kept, per user and kind (or per project for an org)
 *   The cron (lib/files-sweep.ts) removes deleted files from R2 and expires uploads never completed.
 *
 * A file that changes is never overwritten: registering a file whose name the
 * thread already has makes a new object and a new row, one version up, pointing at
 * the one it replaces. Each answer keeps the id of the version it delivered.
 *
 * Key: agent-outputs/{projectId}/{userId}/{uuid}/{fileName}, or chat-answer-data/{projectId}/{userId}/{threadId}/{sha256}.json
 */

import { Hono } from "hono";
import { and, count, desc, eq, inArray, sql, sum } from "drizzle-orm";
import { files, projects, users } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authMiddleware } from "../middleware/auth";
import { assertProjectAccess, type AppContext } from "../lib/project-access";
import { checkObject, deleteObject, signObjectUrl } from "../lib/r2-objects";
import { engineFor, fromEngine } from "../lib/engine-auth";

/** The kinds this router keeps, each under its own prefix. */
const KEY_PREFIXES = { agent_output: "agent-outputs/", chat_answer_data: "chat-answer-data/" } as const;
type Kind = keyof typeof KEY_PREFIXES;
const KINDS = Object.keys(KEY_PREFIXES) as Kind[];
const isKind = (k: unknown): k is Kind => typeof k === "string" && k in KEY_PREFIXES;
const SHA256 = /^[0-9a-f]{64}$/i;
const SAFE_SEGMENT = /^[A-Za-z0-9_-]{1,128}$/;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const MAX_FILE_SIZE = 25 * 1024 * 1024; // 25 MB

const UPLOAD_URL_TTL_SECONDS = 15 * 60;
const DOWNLOAD_URL_TTL_SECONDS = 5 * 60;

const filesRouter = new Hono<{ Bindings: Env; Variables: AppVariables }>();

function sanitizeFileName(name: string): string {
	return name.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 200);
}

/**
 * POST /files/register
 * Auth: the project's engine (lib/engine-auth.ts)
 * Body: { projectId, userId, threadId, fileName, contentType?, fileSize, kind? (default agent_output), sha256? }
 * Returns: { fileId, key, version, uploadUrl, expiresIn }, or { fileId, key, version, exists: true } with no upload
 *
 * chat_answer_data is stored by its content: its key is chat-answer-data/{projectId}/{userId}/{threadId}/{sha256}.json,
 * so the same data twice in a thread is one file. Kept already: its id comes back and nothing is uploaded.
 */
filesRouter.post("/register", async (c) => {
	if (!fromEngine(c)) return c.json({ error: "Unauthorized" }, 401);

	const body = await c.req
		.json<{
			projectId: string;
			userId: string;
			threadId: string;
			fileName: string;
			contentType?: string;
			fileSize: number;
			kind?: string;
			sha256?: string;
		}>()
		.catch(() => null);
	if (!body) return c.json({ error: "Invalid JSON body" }, 400);
	const kind = body.kind ?? "agent_output";
	if (!isKind(kind)) return c.json({ error: `kind must be one of ${KINDS.join(", ")}` }, 400);

	const { projectId, userId, threadId, fileName, fileSize } = body;
	if (!projectId || !UUID.test(projectId)) return c.json({ error: "A valid projectId is required" }, 400);
	const engine = await engineFor(c, projectId);
	if (!engine?.ok) return c.json({ error: engine?.error ?? "Unauthorized" }, engine?.status ?? 401);
	if (!userId || !UUID.test(userId)) return c.json({ error: "A valid userId is required" }, 400);
	if (!threadId || typeof threadId !== "string" || threadId.length > 255) {
		return c.json({ error: "threadId is required" }, 400);
	}
	if (!fileName) return c.json({ error: "fileName is required" }, 400);
	if (typeof fileSize !== "number" || fileSize <= 0) {
		return c.json({ error: "fileSize must be a positive number" }, 400);
	}
	if (fileSize > MAX_FILE_SIZE) {
		return c.json({ error: `File too large. Max ${MAX_FILE_SIZE / 1024 / 1024} MB.` }, 400);
	}
	// A key by content needs the hash, and a thread id that is safe in a path.
	const byContent = kind === "chat_answer_data";
	if (byContent && (typeof body.sha256 !== "string" || !SHA256.test(body.sha256))) {
		return c.json({ error: "sha256 (64 hex characters) is required for chat_answer_data" }, 400);
	}
	if (byContent && !SAFE_SEGMENT.test(threadId)) return c.json({ error: "threadId must be letters, digits, _ or -" }, 400);

	const db = c.get("db");
	const [project] = await db.select({ orgId: projects.orgId }).from(projects).where(eq(projects.id, projectId)).limit(1);
	if (!project) return c.json({ error: "Project not found" }, 404);
	const [user] = await db.select({ id: users.id, orgId: users.orgId, role: users.role }).from(users).where(eq(users.id, userId)).limit(1);
	// An engine with its own key saves files for its organization's people only.
	if (!user || (engine.via === "key" && user.role !== "super_admin" && user.orgId !== project.orgId)) return c.json({ error: "User not found" }, 404);

	const safeName = sanitizeFileName(fileName);

	// The newest confirmed copy of a file with this name in this thread is the one this replaces.
	// An answer's data is never replaced: each answer keeps its own.
	const [previous] = kind !== "agent_output" ? [] : await db
		.select({ id: files.id, version: files.version })
		.from(files)
		.where(
			and(
				eq(files.kind, "agent_output"),
				eq(files.projectId, projectId),
				eq(files.ownerType, "thread"),
				eq(files.ownerId, threadId),
				eq(files.fileName, safeName),
				eq(files.status, "ready"),
			),
		)
		.orderBy(desc(files.version))
		.limit(1);

	const key = byContent
		? `${KEY_PREFIXES[kind]}${projectId}/${userId}/${threadId}/${body.sha256!.toLowerCase()}.json`
		: `${KEY_PREFIXES[kind]}${projectId}/${userId}/${crypto.randomUUID()}/${safeName}`;

	if (byContent) {
		const [kept] = await db.select({ id: files.id, status: files.status, version: files.version }).from(files).where(eq(files.r2Key, key)).limit(1);
		if (kept?.status === "ready") return c.json({ fileId: kept.id, key, version: kept.version, exists: true });
		// Started but never finished, or deleted and not yet swept: uploaded again under the same row.
		const [again] = kept
			? await db.update(files)
				.set({ status: "pending", deletedAt: null, fileName: safeName, contentType: body.contentType ?? null, sizeBytes: fileSize, createdAt: new Date() })
				.where(and(eq(files.id, kept.id), inArray(files.status, ["pending", "deleted", "expired"])))
				.returning({ id: files.id, version: files.version })
			: [];
		if (again) {
			const uploadUrl = await signObjectUrl(c.env, key, "PUT", UPLOAD_URL_TTL_SECONDS);
			return c.json({ fileId: again.id, key, version: again.version, uploadUrl, expiresIn: UPLOAD_URL_TTL_SECONDS });
		}
	}

	const [row] = await db
		.insert(files)
		.values({
			orgId: project.orgId,
			projectId,
			userId,
			kind,
			ownerType: "thread",
			ownerId: threadId,
			fileName: safeName,
			contentType: body.contentType ?? null,
			sizeBytes: fileSize,
			r2Key: key,
			version: previous ? previous.version + 1 : 1,
			previousVersionId: previous?.id ?? null,
		})
		.returning({ id: files.id, version: files.version });

	const uploadUrl = await signObjectUrl(c.env, key, "PUT", UPLOAD_URL_TTL_SECONDS);
	return c.json({ fileId: row.id, key, version: row.version, uploadUrl, expiresIn: UPLOAD_URL_TTL_SECONDS });
});

/**
 * POST /files/:id/complete
 * Auth: the project's engine (lib/engine-auth.ts)
 * Returns: { fileId, fileName, size, contentType, version }
 *
 * The PUT bypasses this worker, so this is where the object is checked: it must
 * exist, be non-empty and be within the size limit. A file that fails is removed.
 */
filesRouter.post("/:id/complete", async (c) => {
	if (!fromEngine(c)) return c.json({ error: "Unauthorized" }, 401);

	const id = c.req.param("id");
	if (!UUID.test(id)) return c.json({ error: "File not found" }, 404);

	const db = c.get("db");
	const [row] = await db.select().from(files).where(and(eq(files.id, id), inArray(files.kind, KINDS))).limit(1);
	if (!row) return c.json({ error: "File not found" }, 404);
	const engine = await engineFor(c, row.projectId);
	// Another project's file is simply not there.
	if (!engine?.ok) return engine?.status === 503 ? c.json({ error: engine.error }, 503) : c.json({ error: "File not found" }, 404);
	if (row.status === "deleted" || row.status === "expired") return c.json({ error: "File is no longer available" }, 410);

	const checked = await checkObject(c.env, row.r2Key);
	if (checked.state === "missing") return c.json({ error: "Upload not found" }, 404);
	if (checked.state === "error") {
		console.error("[files] size check failed", checked.status, row.r2Key);
		return c.json({ error: `Could not check the upload (R2 HTTP ${checked.status})` }, 502);
	}
	if (checked.state === "unreadable") return c.json({ error: "Could not read the uploaded file's size" }, 502);

	if (checked.state === "empty" || checked.size > MAX_FILE_SIZE) {
		await deleteObject(c.env, row.r2Key).catch(() => {});
		await db.update(files).set({ status: "deleted", deletedAt: new Date() }).where(eq(files.id, id));
		return checked.state === "empty"
			? c.json({ error: "The file is empty" }, 400)
			: c.json({ error: `File too large. Max ${MAX_FILE_SIZE / 1024 / 1024} MB.` }, 400);
	}

	await db
		.update(files)
		.set({
			status: "ready",
			sizeBytes: checked.size,
			contentType: checked.contentType ?? row.contentType,
			etag: checked.etag,
		})
		.where(eq(files.id, id));

	return c.json(
		{
			fileId: id,
			fileName: row.fileName,
			size: checked.size,
			contentType: checked.contentType ?? row.contentType,
			version: row.version,
		},
		201,
	);
});

/**
 * POST /files/:id/download
 * Auth: signed-in user (Bearer JWT) — the file's owner, in the file's org
 * Returns: { url, fileName, expiresIn }
 *
 * The permission is decided here, when the link is made: a signed URL can't be
 * revoked, so it is short-lived. A handed-over file is saved as a download; an
 * answer's data is read by the page.
 */
filesRouter.post("/:id/download", authMiddleware, async (c) => {
	const id = c.req.param("id");
	if (!UUID.test(id)) return c.json({ error: "File not found" }, 404);

	const [row] = await c.get("db").select().from(files).where(eq(files.id, id)).limit(1);
	if (!row || row.status !== "ready") return c.json({ error: "File not found" }, 404);

	const isSuperAdmin = c.get("userRole") === "super_admin";
	if (!isSuperAdmin && (row.orgId !== c.get("orgId") || row.userId !== c.get("userId"))) {
		return c.json({ error: "Not permitted for this file" }, 403);
	}

	const url = await signObjectUrl(c.env, row.r2Key, "GET", DOWNLOAD_URL_TTL_SECONDS,
		row.kind === "agent_output" ? { "response-content-disposition": `attachment; filename="${row.fileName}"` } : undefined);
	return c.json({ url, fileName: row.fileName, expiresIn: DOWNLOAD_URL_TTL_SECONDS });
});

/**
 * POST /files/thread-delete
 * Auth: the project's engine
 * Body: { projectId, threadId }
 * Returns: { deleted }: how many files were marked deleted. The sweep removes them from R2.
 */
filesRouter.post("/thread-delete", async (c) => {
	if (!fromEngine(c)) return c.json({ error: "Unauthorized" }, 401);
	const body = await c.req.json<{ projectId?: string; threadId?: string }>().catch(() => null);
	const projectId = body?.projectId;
	const threadId = body?.threadId;
	if (!projectId || !UUID.test(projectId)) return c.json({ error: "A valid projectId is required" }, 400);
	if (!threadId || typeof threadId !== "string" || threadId.length > 255) return c.json({ error: "threadId is required" }, 400);
	const engine = await engineFor(c, projectId);
	if (!engine?.ok) return c.json({ error: engine?.error ?? "Unauthorized" }, engine?.status ?? 401);

	const marked = await c.get("db")
		.update(files)
		.set({ status: "deleted", deletedAt: new Date() })
		.where(and(
			eq(files.projectId, projectId),
			eq(files.ownerType, "thread"),
			eq(files.ownerId, threadId),
			inArray(files.status, ["pending", "ready"]),
		))
		.returning({ id: files.id });
	return c.json({ deleted: marked.length });
});

/**
 * POST /files/delete
 * Auth: the project's engine
 * Body: { projectId, fileIds }: the engine says which are no longer used by any answer.
 * Returns: { deleted }. The sweep removes them from R2.
 */
filesRouter.post("/delete", async (c) => {
	if (!fromEngine(c)) return c.json({ error: "Unauthorized" }, 401);
	const body = await c.req.json<{ projectId?: string; fileIds?: unknown }>().catch(() => null);
	const projectId = body?.projectId;
	if (!projectId || !UUID.test(projectId)) return c.json({ error: "A valid projectId is required" }, 400);
	const ids = body?.fileIds;
	if (!Array.isArray(ids) || !ids.length || ids.length > 500 || !ids.every((id) => typeof id === "string" && UUID.test(id))) {
		return c.json({ error: "fileIds must be 1 to 500 file ids" }, 400);
	}
	const engine = await engineFor(c, projectId);
	if (!engine?.ok) return c.json({ error: engine?.error ?? "Unauthorized" }, engine?.status ?? 401);

	// Only this project's files: an engine never deletes another project's.
	const marked = await c.get("db")
		.update(files)
		.set({ status: "deleted", deletedAt: new Date() })
		.where(and(eq(files.projectId, projectId), inArray(files.id, ids as string[]), inArray(files.status, ["pending", "ready"])))
		.returning({ id: files.id });
	return c.json({ deleted: marked.length });
});

const ADMIN_ROLES = new Set(["super_admin", "org_admin"]);

/**
 * GET /files/usage?projectId=…  or  ?orgId=…
 * Auth: an org admin of that project's org, or a super admin
 * Returns: { totalBytes, files, rows: [{ userId, kind, bytes, files }] } for a project,
 *          or rows by project for an org. Only kept files count (status ready).
 */
filesRouter.get("/usage", authMiddleware, async (c) => {
	if (!ADMIN_ROLES.has(c.get("userRole"))) return c.json({ error: "Only an admin can see usage" }, 403);
	const projectId = c.req.query("projectId");
	const orgId = c.req.query("orgId");
	const db = c.get("db");
	const bytes = sql<number>`coalesce(${sum(files.sizeBytes)}, 0)::bigint`.mapWith(Number);
	const totals = { bytes, files: count() };

	let rows: Array<Record<string, unknown> & { bytes: number; files: number }>;
	if (projectId) {
		const access = await assertProjectAccess(c as AppContext, projectId);
		if (!access.ok) return c.json({ error: access.error }, access.status);
		rows = await db.select({ userId: files.userId, kind: files.kind, ...totals }).from(files)
			.where(and(eq(files.projectId, projectId), eq(files.status, "ready")))
			.groupBy(files.userId, files.kind);
	} else if (orgId && UUID.test(orgId)) {
		if (c.get("userRole") !== "super_admin" && orgId !== c.get("orgId")) return c.json({ error: "Not permitted for this organization" }, 403);
		rows = await db.select({ projectId: files.projectId, ...totals }).from(files)
			.where(and(eq(files.orgId, orgId), eq(files.status, "ready")))
			.groupBy(files.projectId);
	} else {
		return c.json({ error: "projectId or orgId is required" }, 400);
	}
	return c.json({
		totalBytes: rows.reduce((n, r) => n + r.bytes, 0),
		files: rows.reduce((n, r) => n + r.files, 0),
		rows,
	});
});

export default filesRouter;
