// Run from packages/websocket (it borrows the API package's tsx):
//   node --import ../api/node_modules/tsx/dist/loader.mjs --test src/auth/session.test.ts
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { sessionAccess } from './session';

const TOKEN = { policies: [{ source: 'pg', rowFilters: [{ table: 'orders', column: 'region', op: 'in', values: ['EU'] }] }] };
const PROJECT = { policies: [{ source: 'pg', rowFilters: [{ table: 'orders', column: 'region', op: 'in', values: ['US'] }] }] };

describe('sessionAccess: which access configuration a session gets in a project', () => {
	it("uses the SDK token's access first, even when the project has its own", () => {
		assert.deepEqual(sessionAccess(TOKEN, PROJECT), { config: TOKEN, configSource: 'token' });
	});

	it("uses the user's configuration for this project when the token says nothing", () => {
		assert.deepEqual(sessionAccess(null, PROJECT), { config: PROJECT, configSource: 'stored' });
		assert.deepEqual(sessionAccess(undefined, PROJECT), { config: PROJECT, configSource: 'stored' });
	});

	it('gives no restriction when neither the token nor the project sets one', () => {
		assert.deepEqual(sessionAccess(null, null), { config: null, configSource: 'none' });
		assert.deepEqual(sessionAccess(undefined, undefined), { config: null, configSource: 'none' });
	});

	it('keeps an empty token access as the token\'s answer (the customer said something)', () => {
		assert.deepEqual(sessionAccess({}, PROJECT), { config: {}, configSource: 'token' });
		assert.deepEqual(sessionAccess([], PROJECT), { config: [], configSource: 'token' });
	});
});
