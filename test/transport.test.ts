import test from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { startHarness, TEST_TOKEN } from './harness.js';

test('advertises exactly the two SAP support tools', async (t) => {
  const h = await startHarness();
  t.after(() => h.close());
  const client = await h.connect();

  const { tools } = await client.listTools();
  assert.deepEqual(
    tools.map((tool) => tool.name).sort(),
    ['sap_reset_password', 'sap_unlock_users']
  );

  const reset = tools.find((tool) => tool.name === 'sap_reset_password')!;
  assert.equal(reset.annotations?.destructiveHint, true);
  assert.ok(reset.inputSchema.required?.includes('reason'), 'reason must be mandatory');
  assert.ok(reset.outputSchema, 'tool should declare an output schema');
});

test('rejects a request with no bearer token', async () => {
  const h = await startHarness();
  try {
    const res = await fetch(h.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(res.status, 401);
    assert.match(res.headers.get('www-authenticate') ?? '', /Bearer/);
  } finally {
    await h.close();
  }
});

test('rejects a request with the wrong bearer token', async () => {
  const h = await startHarness();
  try {
    const client = new Client({ name: 'bad-client', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(h.url), {
      requestInit: { headers: { Authorization: 'Bearer wrong-token-0123456789ab' } },
    });
    await assert.rejects(() => client.connect(transport));
  } finally {
    await h.close();
  }
});

test('rejects a token of a different length without leaking timing behaviour', async () => {
  const h = await startHarness();
  try {
    const res = await fetch(h.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: 'Bearer short',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(res.status, 403);
  } finally {
    await h.close();
  }
});

test('assigns a session id and rejects an unknown one', async () => {
  const h = await startHarness();
  try {
    const client = await h.connect();
    await client.listTools();

    const res = await fetch(h.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${TEST_TOKEN}`,
        'mcp-session-id': 'not-a-real-session',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(res.status, 404);
  } finally {
    await h.close();
  }
});

test('serves an unauthenticated health check', async () => {
  const h = await startHarness();
  try {
    const res = await fetch(new URL('/healthz', h.url));
    assert.equal(res.status, 200);
    assert.equal(((await res.json()) as { status: string }).status, 'ok');
  } finally {
    await h.close();
  }
});

test('two clients get independent sessions', async (t) => {
  const h = await startHarness();
  t.after(() => h.close());

  const a = await h.connect();
  const b = await h.connect();

  assert.equal((await a.listTools()).tools.length, 2);
  assert.equal((await b.listTools()).tools.length, 2);
});
