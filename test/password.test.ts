import test from 'node:test';
import assert from 'node:assert/strict';
import { generateTempPassword } from '../src/util/password.js';

test('honours the requested length', () => {
  for (const length of [8, 16, 40]) {
    assert.equal(generateTempPassword(length).length, length);
  }
});

test('rejects lengths SAP would not accept', () => {
  assert.throws(() => generateTempPassword(7));
});

test('always contains all four character classes', () => {
  for (let i = 0; i < 200; i++) {
    const pwd = generateTempPassword(8);
    assert.match(pwd, /[A-Z]/, pwd);
    assert.match(pwd, /[a-z]/, pwd);
    assert.match(pwd, /[0-9]/, pwd);
    assert.match(pwd, /[#$%&*+\-=@]/, pwd);
  }
});

test('never starts with a character SAP rejects', () => {
  for (let i = 0; i < 200; i++) {
    const first = generateTempPassword(12)[0]!;
    assert.ok(first !== '!' && first !== '?', `bad leading character: ${first}`);
  }
});

test('excludes visually ambiguous characters', () => {
  for (let i = 0; i < 200; i++) {
    assert.doesNotMatch(generateTempPassword(20), /[O0lI1]/);
  }
});

test('does not repeat itself', () => {
  const seen = new Set(Array.from({ length: 100 }, () => generateTempPassword(16)));
  assert.equal(seen.size, 100);
});
