import test from 'node:test';
import assert from 'node:assert/strict';
import { startHarness, structured } from './harness.js';

const users = { JDOE: { fullName: 'Jane Doe', localLock: true } };

test('writes an attempt and a success record sharing one correlation id', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_reset_password',
      arguments: { username: 'JDOE', reason: 'INC0003001' },
    })
  );

  const records = await h.auditRecords();
  const mine = records.filter((r) => r.correlationId === out.correlationId);

  assert.equal(mine.length, 2);
  assert.equal(mine[0]!.outcome, 'attempt');
  assert.equal(mine[1]!.outcome, 'success');

  for (const record of mine) {
    assert.equal(record.operation, 'reset_password');
    assert.equal(record.targetUser, 'JDOE');
    assert.equal(record.sapClient, '100');
    assert.equal(record.reason, 'INC0003001');
    assert.equal(typeof record.ts, 'string');
    assert.equal(typeof record.sessionId, 'string');
    assert.ok(record.clientIp, 'client IP should be recorded');
  }
});

test('never writes the generated password to the audit trail', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_reset_password',
      arguments: { username: 'JDOE', reason: 'INC0003002' },
    })
  );

  const raw = JSON.stringify(await h.auditRecords());
  assert.ok(out.temporaryPassword, 'a password should have been generated');
  assert.equal(raw.includes(out.temporaryPassword as string), false);
});

test('records a policy denial before any SAP call', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  await client.callTool({
    name: 'sap_reset_password',
    arguments: { username: 'SAP*', reason: 'INC0003003' },
  });

  const records = await h.auditRecords();
  assert.equal(records.length, 1);
  assert.equal(records[0]!.outcome, 'denied');
  assert.equal(records[0]!.targetUser, 'SAP*');
  assert.match(String(records[0]!.detail), /deny list/);
});

test('audits a dry run distinctly from a real change', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  await client.callTool({
    name: 'sap_unlock_users',
    arguments: { usernames: ['JDOE'], reason: 'INC0003004', dryRun: true },
  });

  const outcomes = (await h.auditRecords()).map((r) => r.outcome);
  assert.deepEqual(outcomes, ['attempt', 'dry_run']);
});

test('audits each user of a batch separately under one correlation id', async (t) => {
  const h = await startHarness({ users: { ...users, MSMITH: { localLock: true } } });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_unlock_users',
      arguments: { usernames: ['JDOE', 'MSMITH'], reason: 'INC0003005' },
    })
  );

  const records = await h.auditRecords();
  assert.ok(records.every((r) => r.correlationId === out.correlationId));

  const targets = new Set(records.map((r) => r.targetUser));
  assert.deepEqual([...targets].sort(), ['JDOE', 'MSMITH']);
  assert.equal(records.filter((r) => r.outcome === 'success').length, 2);
});
