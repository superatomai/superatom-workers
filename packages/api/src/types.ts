import type { Database } from "./db";
import type { ProjectAccess } from "./lib/access";

export type Env = {
  DATABASE_URL: string;
  // Signs only the SSO/SAML state tokens now. Access tokens use JWT_SECRETS.
  JWT_SECRET: string;
  // Per-org access-token signing secrets (org:<orgId>, org:__global), shared
  // with sa-websocket. See lib/org-secrets.ts.
  JWT_SECRETS: KVNamespace;
  PLATFORM_UI_URL: string;
  /**
   * Optional comma-separated extra CORS origins, for front-ends not served from
   * a *.superatom.ai subdomain (e.g. a white-labelled client domain). Lets ops
   * add an origin without a code change. Exact matches only.
   */
  ALLOWED_ORIGINS?: string;
  R2_BUCKET: R2Bucket;
  R2_PUBLIC_URL: string; // e.g. "https://sa-assets.superatom.ai" or "https://pub-xxx.r2.dev"
  // Private bucket for client-uploaded source files (Excel/CSV).
  R2_SOURCE_FILES: R2Bucket;
  // Must match R2_SOURCE_FILES's actual bucket_name — the R2 binding API has no
  // getSignedUrl(), so presigned URLs are built by hand against the S3-compatible
  // endpoint and need the bucket name as a plain string.
  R2_SOURCE_FILES_BUCKET_NAME: string;
  // Parcels: large websocket payloads, stored briefly (lib/parcels.ts). Its own
  // bucket, emptied by an R2 lifecycle rule (delete 1 day after upload).
  R2_PARCELS: R2Bucket;
  // R2 S3-compatible API credentials — used by aws4fetch to presign URLs
  // that the worker binding API can't generate natively.
  R2_ACCOUNT_ID: string;
  R2_ACCESS_KEY_ID: string;
  R2_SECRET_ACCESS_KEY: string;
  // Shared secret for backend → worker service calls (e.g. /upload/source-file/signed-get).
  SA_INTERNAL_SERVICE_TOKEN: string;
  /**
   * Cloudflare Turnstile secret for login captcha verification (VAPT 2e513875).
   * Optional: login captcha is skipped until this is set, so the backend can
   * ship before the front-ends send a token. Set it to switch enforcement on.
   */
  TURNSTILE_SECRET_KEY?: string;
  // Voice input (speech-to-text) — see docs/SPEECH-TO-TEXT-DESIGN.md.
  OPENROUTER_API_KEY: string;
  SPEECH_RATE_LIMITER: RateLimit;
  // "true" → run the optional vocabulary-correction pass (§4.3 of the design
  // doc). Leave unset until live testing shows the recognizer-side biasing
  // (provider.options.google.prompt) is not honored.
  SPEECH_CORRECT_TERMS?: string;
  // Built front-end apps, served by hostname: <app>/releases/<buildId>/… + <app>/current.json.
  FRONTEND_BUILDS: R2Bucket;
  // Docker Engine/compose mirrors and per-release deploy bundles.
  INSTALL_ARTIFACTS: R2Bucket;
  // Full report JSON for checklist runs (deploy checklists, later a
  // dev->prod merge-gate checklist). checklist_runs (Postgres) indexes these.
  CHECKLIST_REPORTS: R2Bucket;
  /** Program archives (built + source), one bucket per environment; presigned through the S3 API like source files. */
  PROGRAMS: R2Bucket;
  PROGRAMS_BUCKET_NAME: string;
  // Hostname that serves the super-admin console (UI + /api/*) instead of sa-api.
  SUPERADMIN_HOST: string;
  // Signs super-admin console sessions. Must differ from JWT_SECRET (min 32 chars).
  SUPERADMIN_JWT_SECRET: string;
  SUPERADMIN_LOGIN_LIMITER: RateLimit;
  // ─── Installer host (src/install) ───
  INSTALL_HOST: string;
  INSTALL_RATE_LIMITER: RateLimit;
  // Code source: fine-grained GitHub token, one repo, contents read-only.
  GITHUB_CODE_TOKEN?: string;
  INSTALL_CODE_REPO: string;
  INSTALL_CODE_REF: string;
  INSTALL_GITHUB_API?: string;
  // Signs the short-lived code download links (min 32 chars).
  INSTALL_DOWNLOAD_SECRET?: string;
  // Values handed to new installs.
  INSTALL_SA_API_URL: string;
  // Host a VM runs `docker login`/`docker pull` against (this worker serves /v2).
  INSTALL_REGISTRY_HOST?: string;
  /** "dev" | "prod" — picks the baseline pointer; dev and prod share the bucket. */
  INSTALL_ENV?: string;
  // Client UI links for the install summary; "{slug}" is replaced with the org slug.
  INSTALL_PLATFORM_UI_URL: string;
  INSTALL_USER_UI_URL: string;
  INSTALL_WS_URL?: string;
  RESEND_API_KEY?: string;
  // Announcement emails: sending address (a var) and the unsubscribe-link signing key (a secret).
  EMAIL_FROM?: string;
  /** More From addresses org admins may pick (comma-separated, same verified domain). */
  EMAIL_SENDERS?: string;
  /** Encrypts orgs' own Resend keys at rest (lib/email-keys.ts). */
  EMAIL_KEYS_SECRET?: string;
  /** Encrypts the secrets projects save for their programs (lib/secret-values.ts). A different value per environment. */
  PROJECT_SECRETS_KEY?: string;
  EMAIL_UNSUBSCRIBE_SECRET?: string;
  /** Private R2 bucket for email attachments, reached through the S3 API like source files. */
  EMAIL_ATTACHMENTS_BUCKET_NAME?: string;
  // Per-project LLM proxy keys via the llm-proxy worker's admin API; "dummy" skips it (tests only:
  // a dummy key fails every coding-agent answer). The prefix keeps dev client names apart from prod's.
  LLM_PROXY?: Fetcher;
  LLM_PROXY_ADMIN_SECRET?: string;
  INSTALL_LLM_PROXY_MODE?: string;
  INSTALL_LLM_CLIENT_PREFIX?: string;
  /** Optional: sa-websocket's Broadcaster DO, notified on composition graph publish/rollback. */
  BROADCASTER?: DurableObjectNamespace;
  // Spoken replies (text-to-speech) — POST /speech/synthesize. Each provider is
  // offered only when its key is set; OpenRouter reuses OPENROUTER_API_KEY above.
  CARTESIA_API_KEY?: string;
  /** Cartesia voice id; defaults to "Skylar" (en-US). */
  CARTESIA_VOICE_ID?: string;
  /** OpenRouter speech model and voice; default elevenlabs/eleven-flash-v2.5, "sarah". */
  OPENROUTER_TTS_MODEL?: string;
  OPENROUTER_TTS_VOICE?: string;
};

export type AppVariables = {
  db: Database;
  userId: string;
  orgId: string | null;
  userRole: "super_admin" | "org_admin" | "member";
  /** The caller's organization role: owner, admin, member, a custom role's key, or super_admin. */
  orgRole: string;
  /** The caller's role row (users.role_id), for grants made to a role; null when unset. */
  roleId: string | null;
  /** all, or selected (only their projects); see lib/project-scope.ts. */
  projectScope: string;
  /** What the caller may do (lib/permissions.ts), resolved from their role on every request. */
  permissions: readonly string[];
  /** The caller's login session (refresh-token family), from the token's `sid`; null for older tokens. */
  sessionId: string | null;
  /** "sdk" when the token came from the SDK exchange — such a session always acts as a member. */
  tokenSource: "app" | "sdk";
  /** The project in the path with the caller's access to it, looked up once by the project routes' guard. */
  projectAccess?: ProjectAccess | null;
  /** The caller's permissions in each project asked about so far (middleware/auth.ts projectPermissions). */
  projectPermissions?: Map<string, readonly string[]>;
};
