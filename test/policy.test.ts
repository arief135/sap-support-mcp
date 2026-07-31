import test from 'node:test';
import assert from 'node:assert/strict';
import { UserPolicy } from '../src/security/policy.js';
import { BUILTIN_DENY_LIST } from '../src/config.js';

const policy = (allow: string[] = [], deny: string[] = BUILTIN_DENY_LIST) =>
  new UserPolicy({ allowList: allow, denyList: deny });

test('allows an ordinary user when no allow list is configured', () => {
  assert.equal(policy().check('JDOE').allowed, true);
});

test('is case insensitive', () => {
  assert.equal(policy().check('jdoe').allowed, true);
  assert.equal(policy().check('ddic').allowed, false);
});

test('denies the built-in privileged accounts', () => {
  for (const name of BUILTIN_DENY_LIST) {
    assert.equal(policy().check(name).allowed, false, `${name} should be denied`);
  }
});

test('deny beats allow, even with a wildcard allow list', () => {
  const decision = policy(['*']).check('SAP*');
  assert.equal(decision.allowed, false);
  assert.match(decision.reason!, /deny list/);
});

test('an allow list excludes everything not matching it', () => {
  const p = policy(['SUPPORT_*', 'JDOE']);
  assert.equal(p.check('SUPPORT_A1').allowed, true);
  assert.equal(p.check('JDOE').allowed, true);
  assert.equal(p.check('MSMITH').allowed, false);
  assert.match(p.check('MSMITH').reason!, /allow list/);
});

test('wildcards are anchored, not substring matches', () => {
  const p = policy(['SUPPORT_*']);
  assert.equal(p.check('XSUPPORT_1').allowed, false);
});

test('rejects syntactically invalid user names', () => {
  assert.equal(policy().check('').allowed, false);
  assert.equal(policy().check('WAY_TOO_LONG_NAME').allowed, false);
  assert.equal(policy().check('BAD NAME').allowed, false);
  assert.equal(policy().check('DROP<TABLE').allowed, false);
});

test('a configured deny pattern is merged with the built-ins', () => {
  const p = policy([], [...BUILTIN_DENY_LIST, 'BASIS_*']);
  assert.equal(p.check('BASIS_ADM').allowed, false);
  assert.equal(p.check('DDIC').allowed, false);
  assert.equal(p.check('JDOE').allowed, true);
});
