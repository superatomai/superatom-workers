/**
 * Who may do what with a project's programs: the facts, for the rule in lib/access/rules.ts
 * (programActions). Each program's owner is kept in `objects` like every other owned item's, so
 * it is shared, restricted and handed over like them. A program from before owners were kept has
 * no row there.
 */
import { and, eq } from "drizzle-orm";
import { objects } from "../../db/schema";
import type { Database } from "../../db";
import { PROGRAM_OBJECT, programActions, type Caller, type ObjectRow } from "../access/rules";
import { deniedActionsFor, grantActionsFor } from "../access/records";
import { OBJECT_ACTIONS, type ObjectAction } from "../object-policy";
import type { CatalogueRow } from "./catalogue";

const programRef = (projectId: string, name: string) => `${projectId}:${name}`;

export type ProgramAccess = {
  object: ObjectRow | null;
  /** It has an owner, and none of its versions is published. */
  private: boolean;
  actions: readonly ObjectAction[];
};

/**
 * The caller's access to each program of a project, by name (`name`: just that one).
 * `caller` null: an engine or the publish script (service token), which may do everything.
 */
export async function programsAccess(
  db: Database, caller: Caller | null, projectId: string, builds: readonly Pick<CatalogueRow, "name" | "publishedAt">[], name?: string
): Promise<(name: string) => ProgramAccess> {
  const rows = await db.select().from(objects).where(and(
    eq(objects.type, PROGRAM_OBJECT),
    eq(objects.projectId, projectId),
    ...(name ? [eq(objects.refId, programRef(projectId, name))] : [])
  ));
  const ids = rows.map((o) => o.id);
  const [grants, denies] = caller ? await Promise.all([grantActionsFor(db, caller, ids), deniedActionsFor(db, caller, ids)]) : [];
  const objectOf = new Map(rows.map((o) => [o.refId, o]));
  const published = new Set(builds.filter((b) => b.publishedAt).map((b) => b.name));
  return (program) => {
    const object = objectOf.get(programRef(projectId, program)) ?? null;
    const on = object?.id ?? "";
    return {
      object,
      private: !!object && !published.has(program),
      actions: caller
        ? programActions(caller, projectId, object, published.has(program), grants?.get(on) ?? [], denies?.get(on) ?? [])
        : OBJECT_ACTIONS,
    };
  };
}

/** Makes `ownerId` the owner of a new program. If two people upload the same name at once, the first one wins. */
export async function claimProgram(db: Database, p: { orgId: string; projectId: string; name: string; ownerId: string }): Promise<void> {
  await db.insert(objects)
    .values({ orgId: p.orgId, projectId: p.projectId, type: PROGRAM_OBJECT, refId: programRef(p.projectId, p.name), ownerId: p.ownerId, createdBy: p.ownerId })
    .onConflictDoNothing({ target: [objects.type, objects.refId] });
}
