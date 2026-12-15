import type { Env } from "../../types";

/**
 * Tell the project's DO its access rules changed, so engines fetch them now (ENGINE-ACCESS-PLAN.md).
 * A hint: the number itself is raised by a database trigger, and engines also ask on connect.
 * No-op without BROADCASTER or a project.
 */
export async function notifyAccess(env: Env, projectId: string | null | undefined): Promise<void> {
  if (!env.BROADCASTER || !projectId) return;
  try {
    const stub = env.BROADCASTER.get(env.BROADCASTER.idFromName(projectId));
    await stub.fetch(`https://do/access-changed?projectId=${encodeURIComponent(projectId)}`, { method: "POST" });
  } catch (err) {
    console.warn("[access] change notice failed:", (err as Error)?.message ?? err);
  }
}
