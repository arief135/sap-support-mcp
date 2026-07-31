import test from 'node:test';
import assert from 'node:assert/strict';
import { startHarness, structured } from './harness.js';

const users = {
  ALOCKED: { fullName: 'A Locked', localLock: true },
  BLOCKED: { fullName: 'B Locked', wrongLogonLock: true },
  COPEN: { fullName: 'C Open' },
  DGLOBAL: { fullName: 'D Global', globalLock: true, localLock: true },
};

test('unlocks a locked user and reports why it was locked', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_unlock_users',
      arguments: { usernames: ['alocked'], reason: 'INC0002001' },
    })
  );

  assert.equal(out.unlocked, 1);
  assert.equal(out.failed, 0);
  assert.equal(out.results[0].status, 'unlocked');
  assert.deepEqual(out.results[0].lockReasons, ['admin']);
  assert.equal(h.sap.users.get('ALOCKED')!.localLock, false);
});

test('reports an already-unlocked user without calling BAPI_USER_UNLOCK', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_unlock_users',
      arguments: { usernames: ['COPEN'], reason: 'INC0002002' },
    })
  );

  assert.equal(out.results[0].status, 'already_unlocked');
  assert.equal(out.unlocked, 1);
  assert.deepEqual(
    h.sap.calls.map((c) => c.fn),
    ['BAPI_USER_GET_DETAIL']
  );
});

test('processes a batch independently — one failure does not abort the rest', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_unlock_users',
      arguments: {
        usernames: ['ALOCKED', 'DDIC', 'NOBODY', 'BLOCKED'],
        reason: 'INC0002003',
      },
    })
  );

  assert.equal(out.requested, 4);
  assert.equal(out.unlocked, 2);
  assert.equal(out.failed, 2);

  const byName = Object.fromEntries(out.results.map((r: any) => [r.username, r.status]));
  assert.deepEqual(byName, {
    ALOCKED: 'unlocked',
    DDIC: 'denied',
    NOBODY: 'not_found',
    BLOCKED: 'unlocked',
  });

  // A partially successful batch is not an error — the caller reads per user.
  assert.notEqual((out as any).isError, true);
});

test('de-duplicates repeated names in one batch', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_unlock_users',
      arguments: { usernames: ['ALOCKED', 'alocked', 'ALOCKED'], reason: 'INC0002004' },
    })
  );

  assert.equal(out.requested, 1);
  assert.equal(out.results.length, 1);
});

test('detects a lock that BAPI_USER_UNLOCK cannot clear', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_unlock_users',
      arguments: { usernames: ['DGLOBAL'], reason: 'INC0002005' },
    })
  );

  assert.equal(out.results[0].status, 'failed');
  assert.match(out.results[0].message, /global/i);
  assert.equal(out.failed, 1);
});

test('dry run reports what would happen without unlocking', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_unlock_users',
      arguments: { usernames: ['ALOCKED', 'COPEN'], reason: 'INC0002006', dryRun: true },
    })
  );

  assert.equal(out.results[0].status, 'validated');
  assert.equal(out.results[0].wasLocked, true);
  assert.equal(out.results[1].wasLocked, false);
  assert.equal(h.sap.users.get('ALOCKED')!.localLock, true, 'nothing should have changed');
  assert.ok(!h.sap.calls.some((c) => c.fn === 'BAPI_USER_UNLOCK'));
});

test('a batch where every user fails is marked as a tool error', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const result = await client.callTool({
    name: 'sap_unlock_users',
    arguments: { usernames: ['SAP*', 'DDIC'], reason: 'INC0002007' },
  });

  assert.equal((result as { isError?: boolean }).isError, true);
  assert.equal(structured(result).failed, 2);
});

test('enforces the batch size limit', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const result = (await client.callTool({
    name: 'sap_unlock_users',
    arguments: {
      usernames: Array.from({ length: 26 }, (_, i) => `USER${i}`),
      reason: 'INC0002008',
    },
  })) as { isError?: boolean; content: { text: string }[] };

  assert.equal(result.isError, true);
  assert.match(result.content[0]!.text, /Input validation error/);
  assert.equal(h.sap.calls.length, 0, 'an oversized batch must not reach SAP');
});
