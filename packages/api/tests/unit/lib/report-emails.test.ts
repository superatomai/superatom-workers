import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { checkRecipients, describeSchedule, reportBody, reportSubject, reportUrl, MAX_REPORT_RECIPIENTS } from "../../../src/lib/report-emails";
import { renderMarkdown } from "../../../src/lib/email-layout";
import { skipReason } from "../../../src/lib/email-campaigns";

const A = "11111111-1111-4111-8111-111111111111";
const B = "22222222-2222-4222-8222-222222222222";
const report = { orgSlug: "acme", projectId: "p1", appId: "r1" };

describe("report email recipients", () => {
  it("keeps people who can open the report, once each", () => {
    assert.deepEqual(checkRecipients([A, A], new Set([A, B])), { ok: true, userIds: [A] });
  });

  it("refuses an empty list, non-ids, too many, and anyone who can't open it", () => {
    assert.equal(checkRecipients([], new Set([A])).ok, false);
    assert.equal(checkRecipients("a@b.com", new Set([A])).ok, false);
    assert.equal(checkRecipients([1], new Set([A])).ok, false);
    const many = Array.from({ length: MAX_REPORT_RECIPIENTS + 1 }, (_, i) => `u${i}`);
    assert.equal(checkRecipients(many, new Set(many)).ok, false);
    assert.deepEqual(checkRecipients([A, B], new Set([A])), { ok: false, error: "One recipient can't open this report" });
  });
});

describe("who a send skips", () => {
  it("skips the unsubscribed, for any email", () => {
    assert.equal(skipReason({ userId: A, unsubscribed: true }, null), "Unsubscribed");
    assert.equal(skipReason({ userId: A, unsubscribed: false }, null), null);
  });

  it("for an app's email, skips whoever can't open it at this run", () => {
    assert.equal(skipReason({ userId: B, unsubscribed: false }, new Set([A])), "No access");
    assert.equal(skipReason({ userId: A, unsubscribed: false }, new Set([A])), null);
  });
});

describe("report email link", () => {
  it("opens the report as an app in the org's runtime", () => {
    assert.equal(reportUrl({ INSTALL_USER_UI_URL: "https://{slug}.superatom.ai" }, report), "https://acme.superatom.ai/p1/apps/r1");
  });

  it("works with a fixed address (dev, local) and a trailing slash", () => {
    assert.equal(reportUrl({ INSTALL_USER_UI_URL: "http://localhost:5174/" }, report), "http://localhost:5174/p1/apps/r1");
  });
});

describe("report email content", () => {
  it("describes each kind of schedule", () => {
    const tz = { time: "09:00", timezone: "Asia/Kolkata" };
    assert.equal(describeSchedule({ ...tz, frequency: "daily" }), "Sent every day at 09:00 (Asia/Kolkata).");
    assert.equal(describeSchedule({ ...tz, frequency: "weekly", dayOfWeek: "monday" }), "Sent every Monday at 09:00 (Asia/Kolkata).");
    assert.equal(describeSchedule({ ...tz, frequency: "monthly", dayOfMonth: "1" }), "Sent on the 1st of every month at 09:00 (Asia/Kolkata).");
    assert.equal(describeSchedule({ ...tz, frequency: "monthly", dayOfMonth: "last" }), "Sent on the last day of every month at 09:00 (Asia/Kolkata).");
    assert.equal(describeSchedule({ ...tz, frequency: "yearly", dayOfMonth: "12", monthOfYear: "3" }), "Sent every year on the 12th of March at 09:00 (Asia/Kolkata).");
  });

  it("uses the sender's subject, else the report's current name", () => {
    assert.equal(reportSubject("  Weekly numbers ", "Sales"), "Weekly numbers");
    assert.equal(reportSubject("", "Sales"), "Report: Sales");
  });

  it("puts the title, message, button and schedule line together", () => {
    const md = reportBody({ reportName: "Sales", message: "Hi **team**", url: "https://acme.superatom.ai/p1/apps/r1", schedule: { frequency: "daily", time: "09:00", timezone: "UTC" } });
    const html = renderMarkdown(md);
    assert.match(html, /Sales/);
    assert.match(html, /<strong>team<\/strong>/);
    assert.match(html, /href="https:\/\/acme\.superatom\.ai\/p1\/apps\/r1"[^>]*>View report</);
    assert.match(html, /<em>Sent every day at 09:00 \(UTC\)\.<\/em>/);
  });

  it("leaves out an empty message and, for a send now, the schedule line", () => {
    const md = reportBody({ reportName: "Sales", message: "  ", url: "https://x.ai/p/apps/r", schedule: null });
    assert.equal(md, "## Sales\n\n[button: View report](https://x.ai/p/apps/r)");
  });
});
