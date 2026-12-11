import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableName, type Table } from "drizzle-orm";
import { reportEmailRouter, type ReportEmailDeps } from "../../../src/routes/report-emails";

const APP = "11111111-1111-4111-8111-111111111111";
const PROJECT = "22222222-2222-4222-8222-222222222222";
const ORG = "33333333-3333-4333-8333-333333333333";
const JANE = "44444444-4444-4444-8444-444444444444";
const SAM = "55555555-5555-4555-8555-555555555555";
const OUTSIDER = "66666666-6666-4666-8666-666666666666";

const reportAccess = { app: { id: APP, type: "report", projectId: PROJECT }, orgId: ORG, actions: ["view"] };
const REPORT = { appId: APP, name: "Weekly sales", projectId: PROJECT, orgId: ORG, orgSlug: "acme" };
const DAILY = { frequency: "daily", time: "09:00", timezone: "Asia/Kolkata" };
const good = { schedule: DAILY, recipients: [JANE, SAM], subject: "Sales", message: "Numbers inside", enabled: true };

type Rows = Record<string, any[]>;
const json = (res: Response): Promise<any> => res.json();

/** Rows by table; conditions are ignored, so each test keeps only the rows it means. */
function fakeDb(rows: Rows) {
  const of = (t: Table) => (rows[getTableName(t)] ??= []);
  return {
    select: () => ({
      from: (t: Table) => {
        const q: any = { then: (done: any, fail: any) => Promise.resolve(of(t)).then(done, fail) };
        q.where = q.limit = () => q;
        return q;
      },
    }),
    insert: (t: Table) => ({
      values: (v: any) => {
        const row = { id: `row-${of(t).length + 1}`, parentId: null, sentCount: 0, failedCount: 0, error: null, scheduledAt: null, updatedAt: new Date(), ...v };
        of(t).push(row);
        return { returning: async () => [row] };
      },
    }),
    update: (t: Table) => ({
      set: (v: any) => ({ where: () => ({ returning: async () => [Object.assign(of(t)[0], v)] }) }),
    }),
    delete: (t: Table) => ({ where: async () => { rows[getTableName(t)] = []; } }),
  };
}

type Options = {
  rows?: Rows;
  access?: unknown;
  mayEmail?: boolean;
  sdk?: boolean;
  readers?: string[];
  report?: unknown;
  outcome?: Record<string, unknown>;
};

function setup(o: Options = {}) {
  const rows: Rows = { email_campaigns: [], ...o.rows };
  const db = fakeDb(rows);
  const sent: string[] = [];
  const deps: ReportEmailDeps = {
    auth: async (c, next) => {
      c.set("db", db as any);
      c.set("userId", JANE);
      if (o.sdk) c.set("tokenSource", "sdk" as any);
      await next();
    },
    appAccess: async () => (o.access === undefined ? reportAccess : o.access) as any,
    mayEmail: async () => o.mayEmail ?? true,
    readers: async () => new Set(o.readers ?? [JANE, SAM]),
    report: async () => (o.report === undefined ? REPORT : o.report) as any,
    branding: async () => null,
    send: async (_env, _db, id) => {
      sent.push(id);
      Object.assign(rows.email_campaigns.find((r) => r.id === id), o.outcome ?? { status: "sent", sentCount: 2 });
    },
  };
  const app = new Hono<any>();
  app.route("/apps/:appId/email-schedule", reportEmailRouter(deps));
  const call = (method: string, path = "", body?: unknown) =>
    app.request(
      `/apps/${APP}/email-schedule${path}`,
      { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) },
      { INSTALL_USER_UI_URL: "https://{slug}.superatom.ai" }
    );
  return { call, rows, sent };
}

describe("report email: who may", () => {
  it("hides the report from someone who can't open it, and from a non-report app", async () => {
    assert.equal((await setup({ access: null }).call("GET")).status, 404);
    assert.equal((await setup({ access: { ...reportAccess, actions: [] } }).call("GET")).status, 404);
    assert.equal((await setup({ access: { ...reportAccess, app: { ...reportAccess.app, type: "dashboard" } } }).call("GET")).status, 404);
  });

  it('needs "Email reports" in the project for every route', async () => {
    const { call } = setup({ mayEmail: false });
    for (const [method, path] of [["GET", ""], ["PUT", ""], ["DELETE", ""], ["POST", "/send"], ["POST", "/preview"]]) {
      assert.equal((await call(method, path, method === "GET" || method === "DELETE" ? undefined : good)).status, 403);
    }
  });

  it("lets an SDK session read but not change or send", async () => {
    const { call, sent } = setup({ sdk: true });
    assert.equal((await call("GET")).status, 200);
    assert.equal((await call("PUT", "", good)).status, 403);
    assert.equal((await call("POST", "/send", good)).status, 403);
    assert.equal(sent.length, 0);
  });
});

describe("report email: the schedule", () => {
  it("is null before one is saved", async () => {
    assert.deepEqual(await (await setup().call("GET")).json(), { schedule: null });
  });

  it("saves one schedule for the report, due at its next run", async () => {
    const { call, rows } = setup();
    const res = await call("PUT", "", good);
    assert.equal(res.status, 200);
    const { schedule } = await json(res);
    assert.equal(schedule.enabled, true);
    assert.deepEqual(schedule.recipients, [JANE, SAM]);
    assert.ok(new Date(schedule.nextRunAt).getTime() > Date.now());
    const [row] = rows.email_campaigns;
    assert.equal(row.appId, APP);
    assert.equal(row.orgId, ORG);
    assert.equal(row.category, "reports");
    assert.equal(row.status, "scheduled");
    assert.equal(row.bodyMarkdown, "Numbers inside");
  });

  it("updates the same schedule on a second save, and pausing clears its next run", async () => {
    const { call, rows } = setup();
    await call("PUT", "", good);
    const res = await call("PUT", "", { ...good, enabled: false, message: "" });
    const { schedule } = await json(res);
    assert.equal(rows.email_campaigns.length, 1);
    assert.equal(schedule.enabled, false);
    assert.equal(schedule.nextRunAt, null);
    assert.equal(rows.email_campaigns[0].status, "draft");
    assert.equal(rows.email_campaigns[0].bodyMarkdown, "", "a cleared message stays empty");
  });

  it("refuses bad input and saves nothing", async () => {
    const { call, rows } = setup({ readers: [JANE] });
    for (const bad of [
      { ...good, schedule: { ...DAILY, time: "25:00" } },
      { ...good, enabled: "yes" },
      { ...good, recipients: [] },
      { ...good, recipients: [JANE, OUTSIDER] },
      { ...good, recipients: [JANE], subject: "a\nBcc: x@y.com" },
      { ...good, recipients: [JANE], schedule: { ...DAILY, frequency: "once", scheduledDate: "2020-01-01" } },
    ]) assert.equal((await call("PUT", "", bad)).status, 400, JSON.stringify(bad));
    assert.equal(rows.email_campaigns.length, 0);
  });

  it("is removed by DELETE", async () => {
    const { call, rows } = setup();
    await call("PUT", "", good);
    assert.deepEqual(await (await call("DELETE")).json(), { deleted: true });
    assert.equal(rows.email_campaigns.length, 0);
    assert.deepEqual(await (await call("DELETE")).json(), { deleted: false });
  });
});

describe("report email: send now", () => {
  it("sends once and answers with what happened", async () => {
    const { call, rows, sent } = setup();
    const res = await call("POST", "/send", { recipients: [JANE, SAM], message: "Hi" });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { status: "sent", sentCount: 2, failedCount: 0, error: null });
    assert.equal(sent.length, 1);
    assert.equal(rows.email_campaigns[0].schedule, undefined, "a send now is not a schedule");
    assert.equal(rows.email_campaigns[0].appId, APP);
  });

  it("says it failed, with the reason, when nothing went out", async () => {
    const { call } = setup({ outcome: { status: "failed", error: "Daily limit reached" } });
    const res = await call("POST", "/send", { recipients: [JANE] });
    assert.equal(res.status, 502);
    assert.equal((await json(res)).error, "Daily limit reached");
  });

  it("says it's still sending when the rest is left to the cron", async () => {
    const res = await setup({ outcome: { status: "scheduled", sentCount: 1 } }).call("POST", "/send", { recipients: [JANE] });
    assert.equal(res.status, 202);
    assert.equal((await json(res)).status, "sending");
  });

  it("sends nothing to someone who can't open the report", async () => {
    const { call, rows, sent } = setup({ readers: [JANE] });
    assert.equal((await call("POST", "/send", { recipients: [OUTSIDER] })).status, 400);
    assert.equal(sent.length, 0);
    assert.equal(rows.email_campaigns.length, 0);
  });
});

describe("report email: preview", () => {
  it("shows the email as sent: report name, message, link and schedule line", async () => {
    const { call } = setup({ rows: { users: [{ name: "Jane Doe" }], organizations: [{ name: "Acme" }] } });
    const res = await call("POST", "/preview", { message: "Hello **team**", schedule: DAILY });
    assert.equal(res.status, 200);
    const { subject, html } = await json(res);
    assert.equal(subject, "Report: Weekly sales");
    assert.match(html, /Weekly sales/);
    assert.match(html, /<strong>team<\/strong>/);
    assert.match(html, /href="https:\/\/acme\.superatom\.ai\/22222222-2222-4222-8222-222222222222\/apps\/11111111-1111-4111-8111-111111111111"/);
    assert.match(html, /Sent every day at 09:00 \(Asia\/Kolkata\)/);
  });

  it("refuses a bad schedule, and a report that's gone", async () => {
    assert.equal((await setup().call("POST", "/preview", { schedule: { frequency: "hourly" } })).status, 400);
    assert.equal((await setup({ report: null }).call("POST", "/preview", {})).status, 404);
  });
});
