import test from 'node:test';
import assert from 'node:assert/strict';
import { startHarness, structured } from './harness.js';

const users = {
  JDOE: { fullName: 'Jane Doe', email: 'jane@example.com', password: 'old-password' },
  MLOCKED: { fullName: 'Max Locked', localLock: true, wrongLogonLock: true },
};

test('resets the password and reports it must be changed at next logon', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const result = await client.callTool({
    name: 'sap_reset_password',
    arguments: { username: 'jdoe', reason: 'INC0001234' },
  });

  const out = structured(result);
  assert.equal(out.status, 'reset');
  assert.equal(out.username, 'JDOE');
  assert.equal(out.mustChangeAtNextLogon, true);
  assert.equal(out.stillLocked, false);
  assert.equal(typeof out.temporaryPassword, 'string');
  assert.equal((out.temporaryPassword as string).length, 16);

  // The password actually reached the mock SAP system.
  assert.equal(h.sap.users.get('JDOE')!.password, out.temporaryPassword);
  assert.deepEqual(
    h.sap.calls.map((c) => c.fn),
    ['BAPI_USER_GET_DETAIL', 'BAPI_USER_CHANGE']
  );
});

test('warns that a locked account still needs unlocking', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_reset_password',
      arguments: { username: 'MLOCKED', reason: 'INC0001235' },
    })
  );

  assert.equal(out.status, 'reset');
  assert.equal(out.stillLocked, true);
  assert.match(out.message as string, /still locked/i);
});

test('refuses a protected account without calling SAP', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const result = await client.callTool({
    name: 'sap_reset_password',
    arguments: { username: 'DDIC', reason: 'INC0001236' },
  });

  assert.equal((result as { isError?: boolean }).isError, true);
  assert.equal(structured(result).status, 'denied');
  assert.equal(h.sap.calls.length, 0, 'no SAP call should have been made');
});

test('reports a user that does not exist', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const result = await client.callTool({
    name: 'sap_reset_password',
    arguments: { username: 'NOBODY', reason: 'INC0001237' },
  });

  assert.equal((result as { isError?: boolean }).isError, true);
  assert.equal(structured(result).status, 'not_found');
  assert.equal(h.sap.calls.length, 1, 'only the lookup should have run');
});

test('dry run validates without changing the password', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_reset_password',
      arguments: { username: 'JDOE', reason: 'INC0001238', dryRun: true },
    })
  );

  assert.equal(out.status, 'validated');
  assert.equal(out.temporaryPassword, undefined);
  assert.equal(h.sap.users.get('JDOE')!.password, 'old-password');
  assert.deepEqual(
    h.sap.calls.map((c) => c.fn),
    ['BAPI_USER_GET_DETAIL']
  );
});

test('surfaces a SOAP fault as a tool error rather than throwing', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();
  h.sap.faultOn.add('BAPI_USER_CHANGE');

  const result = await client.callTool({
    name: 'sap_reset_password',
    arguments: { username: 'JDOE', reason: 'INC0001239' },
  });

  assert.equal((result as { isError?: boolean }).isError, true);
  assert.equal(structured(result).status, 'failed');
  assert.match(structured(result).message as string, /SOAP fault|SYSTEM_FAILURE/);
});

test('an allow list blocks users outside it', async (t) => {
  const h = await startHarness({ users, env: { USER_ALLOW_LIST: 'SUPPORT_*' } });
  t.after(() => h.close());
  const client = await h.connect();

  const out = structured(
    await client.callTool({
      name: 'sap_reset_password',
      arguments: { username: 'JDOE', reason: 'INC0001240' },
    })
  );

  assert.equal(out.status, 'denied');
  assert.match(out.message as string, /allow list/);
});

test('rejects an over-long username at the schema boundary', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const result = (await client.callTool({
    name: 'sap_reset_password',
    arguments: { username: 'THIS_NAME_IS_FAR_TOO_LONG', reason: 'INC0001241' },
  })) as { isError?: boolean; content: { text: string }[] };

  assert.equal(result.isError, true);
  assert.match(result.content[0]!.text, /Input validation error/);
  assert.equal(h.sap.calls.length, 0, 'invalid input must not reach SAP');
});

test('requires a reason on every call', async (t) => {
  const h = await startHarness({ users });
  t.after(() => h.close());
  const client = await h.connect();

  const result = (await client.callTool({
    name: 'sap_reset_password',
    arguments: { username: 'JDOE' },
  })) as { isError?: boolean; content: { text: string }[] };

  assert.equal(result.isError, true);
  assert.match(result.content[0]!.text, /reason/);
  assert.equal(h.sap.calls.length, 0);
});
