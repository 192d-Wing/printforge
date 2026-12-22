import assert from 'node:assert/strict';
import { after, beforeEach, mock, test } from 'node:test';

class MemoryStorage {
  data = new Map<string, string>();
  getItem = (key: string) => this.data.get(key) ?? null;
  setItem = (key: string, value: string) => void this.data.set(key, value);
  removeItem = (key: string) => void this.data.delete(key);
}
const local = new MemoryStorage();
const tab = new MemoryStorage();
Object.defineProperty(globalThis, 'localStorage', { value: local, configurable: true });
Object.defineProperty(globalThis, 'sessionStorage', { value: tab, configurable: true });

class FakeChannel {
  static all: FakeChannel[] = [];
  onmessage: (() => void) | null = null;
  constructor() {
    FakeChannel.all.push(this);
  }
  postMessage() {
    for (const c of FakeChannel.all) if (c !== this) c.onmessage?.();
  }
}
Object.defineProperty(globalThis, 'BroadcastChannel', { value: FakeChannel });
local.setItem('pf_admin_token', 'pasted by an old version');

const auth = await import('../src/lib/auth.ts');
const { finishSignIn, startSignIn } = await import('../src/lib/signIn.ts');
const { api } = await import('../src/lib/api.ts');

/// Another document with the same storage: a reload or a duplicated tab.
const secondTab = async (name: string) =>
  (await import(`../src/lib/auth.ts?${name}`)) as typeof auth;

interface Sent {
  path: string;
  body: Record<string, string>;
}
let sent: Sent[] = [];

function answer(status: number, body: unknown) {
  sent = [];
  globalThis.fetch = async (path, init) => {
    sent.push({ path: String(path), body: JSON.parse(String(init?.body ?? '{}')) });
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
  };
}

const session = { access_token: 'a.b.c', token_type: 'Bearer', expires_in: 3600 };

beforeEach(() => {
  auth.endSession('signed_out');
  tab.data.clear();
});

// Stops the expiry timer, which would keep Node.js running.
after(() => auth.endSession('signed_out'));

test('a token pasted into an old version is deleted', () => {
  assert.deepEqual([...local.data.keys()], ['pf_sign_outs']);
});

test('a sign-in returns to the page the user wanted and keeps the token in the tab', async () => {
  answer(200, { redirect_url: 'https://idp.example.mil/authorize' });
  assert.equal(await startSignIn('/reports?x=1'), 'https://idp.example.mil/authorize');
  assert.deepEqual(sent, [{ path: '/enroll/login', body: { banner_accepted: true } }]);

  answer(200, session);
  const page = await finishSignIn('?state=s1&code=c1&iss=https%3A%2F%2Fidp&session_state=z');
  assert.equal(page, '/reports?x=1');
  assert.deepEqual(sent[0]?.body, { state: 's1', code: 'c1', iss: 'https://idp' });
  assert.equal(auth.getToken(), 'a.b.c');
  assert.deepEqual([...local.data.keys()], ['pf_sign_outs']);
});

test('one answer is sent once', async () => {
  answer(200, session);
  await Promise.all([finishSignIn('?state=s2&code=c'), finishSignIn('?state=s2&code=c')]);
  assert.equal(sent.length, 1);
});

test('only pages of this application are opened after a sign-in', async () => {
  const bad = ['https://evil.example', '//evil.example', '/\\evil.example', '/login', ''];
  for (const [i, page] of bad.entries()) {
    answer(200, session);
    tab.setItem('pf_return_to', page);
    assert.equal(await finishSignIn(`?state=r${i}&code=c`), '/', page);
  }
});

test('refusals are told apart and start no session', async () => {
  const cases: [number, unknown, string, string][] = [
    [401, { request_id: 'r' }, '&code=c', 'failed'],
    [401, { request_id: 'r' }, '&error=access_denied', 'cancelled'],
    [403, { request_id: 'r' }, '&code=c', 'suspended'],
    [404, '', '&code=c', 'not_configured'],
    [200, '<!doctype html>', '&code=c', 'not_configured'],
    [429, { request_id: 'r' }, '&code=c', 'too_many'],
    [503, { request_id: 'r' }, '&error=access_denied', 'unavailable'],
  ];
  for (const [i, [status, body, query, failure]] of cases.entries()) {
    answer(status, body);
    await assert.rejects(finishSignIn(`?state=f${i}${query}`), { failure });
    assert.equal(sent.length, 1);
    assert.equal(auth.getToken(), null);
  }
  answer(200, session);
  await assert.rejects(finishSignIn('?code=c'), { failure: 'failed' });
  assert.equal(sent.length, 0);
});

test('a session ends on time and tells the page', () => {
  mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1_000_000 });
  let told = 0;
  const stop = auth.subscribe(() => told++);
  auth.startSession('t', 60);
  mock.timers.tick(59_000);
  assert.equal(auth.getToken(), 't');
  mock.timers.tick(1_000);
  assert.equal(auth.getToken(), null);
  assert.equal(auth.getEndReason(), 'expired');
  assert.equal(tab.data.size, 0);
  assert.equal(told, 2);
  stop();
  mock.timers.reset();
});

test('a session is over on time even if the timer is late', () => {
  mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  auth.startSession('t', 60);
  mock.timers.setTime(1_060_000);
  assert.equal(auth.getToken(), null);
  mock.timers.reset();
});

test('a reload keeps the session, and signing out ends it in every tab', async () => {
  auth.startSession('t', 60);
  const copy = await secondTab('copy');
  assert.equal(copy.getToken(), 't');
  copy.endSession('signed_out');
  assert.equal(auth.getToken(), null);
  assert.equal(auth.getEndReason(), 'signed_out');
});

test('an expired session in one tab leaves the others alone', async () => {
  auth.startSession('t', 60);
  const copy = await secondTab('expired');
  copy.endSession('expired');
  assert.equal(auth.getToken(), 't');
});

test('a refused token ends the session, but not a newer one', async () => {
  answer(401, { request_id: 'r' });
  auth.startSession('old', 60);
  const late = api.alerts();
  auth.startSession('new', 60);
  await assert.rejects(late, { status: 401 });
  assert.equal(auth.getToken(), 'new');

  await assert.rejects(api.alerts(), { status: 401 });
  assert.equal(auth.getToken(), null);
  assert.equal(auth.getEndReason(), 'expired');

  answer(403, {});
  auth.startSession('t', 60);
  await assert.rejects(api.alerts(), { status: 403 });
  assert.equal(auth.getToken(), 't');
});

test('a tab that was not loaded during a sign-out is signed out too', async () => {
  auth.startSession('t', 60);
  const stored = tab.getItem('pf_session')!;
  auth.endSession('signed_out');
  tab.setItem('pf_session', stored);
  assert.equal((await secondTab('unloaded')).getToken(), null);
  assert.equal(tab.getItem('pf_session'), null);

  auth.startSession('next', 60);
  const reloaded = await secondTab('next');
  assert.equal(reloaded.getToken(), 'next');
});
