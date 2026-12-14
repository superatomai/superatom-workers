/**
 * Identity of the sender, stamped by the DO from the session token the worker
 * verified at handshake — never from anything the client put in the message.
 *
 * Present only when the sender's socket carries a verified session, so a
 * deployment with WS_AUTH_ENFORCE off simply never sees it. Consumers must
 * treat its ABSENCE as "unknown", never as "trusted".
 */
export type AccessConfigSource = 'token' | 'stored' | 'none';

export interface MessageAuthContext {
	userId: string;
	orgId?: string;
	role?: string;
	/** The user's role in this project and their org role (role ids), which the engine matches access rules on. */
	projectRoleId?: string;
	orgRoleId?: string;
	/** Their project role is the built-in project Admin. */
	projectAdmin?: boolean;
	/** Verified data-access config from the users table — see VerifiedSession.config. */
	config?: unknown;
	/**
	 * Where that config came from — the customer's token, the platform's stored
	 * copy, or neither. The engine records it per question, and it cannot be
	 * worked out from `config` alone: an absent config could be either "the
	 * customer sent nothing" or "the user has no restriction".
	 */
	configSource?: AccessConfigSource;
	/**
	 * Fingerprint of `config`, resolving to a row in access_configs. Computed
	 * HERE and only here: the engine forwards this string rather than hashing
	 * the same config again, so the two can never drift apart. Absent when the
	 * user has no restriction — `configSource` says 'none' instead.
	 */
	accessHash?: string;
	/** The knowledge graph this user's questions use: "draft" or a release seq. Absent = the live release. */
	graphVersion?: 'draft' | number;
}

/**
 * Who sent a message, read from the socket's attachment (it survives
 * hibernation). Identity fields are set only for a verified session.
 */
export type ClientInfo = {
	clientId: string;
	type: string;
	projectId?: string;
	userId?: string;
	orgId?: string;
	role?: string;
	projectRoleId?: string;
	projectAdmin?: boolean;
	orgRoleId?: string;
	config?: unknown;
	configSource?: AccessConfigSource;
	accessHash?: string;
	authenticated?: boolean;
};

export interface BroadcastMessage {
    id:string
	type: string;
	from:{
		type?:'runtime' | 'data-agent' | 'db-bridge' | 'admin' | 'system';
		id?: string;
	};
	payload : any;
	to?:{
		type?:'runtime' | 'data-agent' | 'db-bridge' | 'admin' | 'system';
		id?: string;
	};
	authContext?: MessageAuthContext;
}

export interface Env {
	BROADCASTER: DurableObjectNamespace;
	DATABASE_URL: string;
	SUPERATOM_SERVICE_KEY: string;
}

export interface BroadcastClient {
	id: string;
	socket: WebSocket;
	type: string;
	connectedAt: number;
	metadata?: {
		userAgent: string | null;
		origin: string | null;
	};
}

/**
 * One entry in the per-project data-source registry, KEYED BY Data Source ID.
 * The DO always looks up by Data Source ID, so that is the primary key.
 *
 * - proxyId: stable id of the proxy that manages this data source.
 * - wsId:    the CURRENT owning WebSocket connection (the DO's per-connection
 *            `clientId`). Changes on reconnect, so it's refreshed on every
 *            REGISTER_PROXY — it's where the DO forwards DS_QUERY messages.
 */
export interface DataSourceRecord {
	dataSourceId: string;
	proxyId: string;
	wsId: string;
	lastSeen: number;
}
