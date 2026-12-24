import assert from 'node:assert/strict';
import { createServer, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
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

const realFetch = globalThis.fetch;

const auth = await import('../src/lib/auth.ts');
const { finishSignIn, getProviderSignOut, signOut, startSignIn, subscribeProviderSignOut } = await import('../src/lib/signIn.ts');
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

const LOGOUT = 'https://idp.example.mil/logout?client_id=printforge-api';

const RECORD = '/api/v1/session/sign-out';

/// Takes the place of the browser's `location`.
let visited: string[] = [];
let assign = (url: string) => void visited.push(url);
Object.defineProperty(globalThis, 'location', {
  value: { assign: (url: string) => assign(url) },
  configurable: true,
});

/// The states that `action` goes through.
async function statesDuring(action: () => Promise<void>): Promise<string[]> {
  visited = [];
  const states: string[] = [];
  const stop = subscribeProviderSignOut(() => states.push(getProviderSignOut()));
  await action();
  stop();
  return states;
}

test('signing out ends the session in every tab before the provider is contacted', async () => {
  auth.startSession('t', 60);
  const other = await secondTab('provider');
  assert.equal(other.getToken(), 't');
  const requests: unknown[] = [];
  globalThis.fetch = async (path, init) => {
    requests.push([path, init?.method, init?.headers, init?.body]);
    assert.equal(auth.getToken(), null);
    assert.equal(other.getToken(), null);
    assert.equal(tab.getItem('pf_session'), null);
    return new Response(JSON.stringify({ redirect_url: LOGOUT }));
  };
  const states = await statesDuring(signOut);
  // Only the audit record names the user, and only in a header.
  assert.deepEqual(requests, [
    [RECORD, 'POST', { Authorization: 'Bearer t' }, undefined],
    ['/enroll/logout', 'GET', { Accept: 'application/json' }, undefined],
  ]);
  assert.deepEqual(states, ['starting', 'left']);
  assert.deepEqual(visited, [LOGOUT]);
  assert.equal(auth.getEndReason(), 'signed_out');
  // Nothing about it is stored.
  assert.equal(tab.data.size, 0);
  assert.deepEqual([...local.data.keys()], ['pf_sign_outs']);
});

test('a sign-out is recorded once, and nothing waits for the record', async () => {
  const records: RequestInit[] = [];
  const outcomes: (() => Promise<Response>)[] = [
    async () => new Response(null, { status: 204 }),
    async () => new Response('', { status: 401 }),
    async () => new Response('', { status: 503 }),
    async () => {
      throw new TypeError('network error');
    },
    () => new Promise(() => {}),
  ];
  for (const outcome of outcomes) {
    records.length = 0;
    globalThis.fetch = async (path, init) => {
      if (path !== RECORD) return new Response(JSON.stringify({ redirect_url: LOGOUT }));
      records.push(init!);
      return outcome();
    };
    auth.startSession('t', 60);
    assert.deepEqual(await statesDuring(signOut), ['starting', 'left']);
    assert.deepEqual(visited, [LOGOUT]);
    assert.equal(auth.getToken(), null);
    assert.equal(auth.getEndReason(), 'signed_out');

    // A second click finds no session.
    await signOut();
    assert.equal(records.length, 1);
    // The request outlives the page.
    assert.equal(records[0]?.keepalive, true);
  }
});

test('a provider without a sign-out page is not an error', async () => {
  answer(200, { redirect_url: null });
  auth.startSession('t', 60);
  assert.deepEqual(await statesDuring(signOut), ['starting', 'not_offered']);
  assert.deepEqual(visited, []);
});

test('the session ends even if the sign-out at the provider cannot start', async () => {
  const cases: [number, unknown][] = [
    [503, { request_id: 'r' }],
    [404, ''],
    [429, { request_id: 'r' }],
    [200, '<!doctype html>'],
    [200, {}],
    [200, { redirect_url: '' }],
  ];
  for (const [status, body] of cases) {
    answer(status, body);
    auth.startSession('t', 60);
    assert.deepEqual(await statesDuring(signOut), ['starting', 'failed'], `${status} ${body}`);
    assert.equal(auth.getToken(), null);
    assert.deepEqual(visited, []);
  }

  globalThis.fetch = async () => {
    throw new TypeError('network error');
  };
  auth.startSession('t', 60);
  assert.deepEqual(await statesDuring(signOut), ['starting', 'failed']);
  assert.equal(auth.getToken(), null);

  // The browser refuses the address.
  const working = assign;
  assign = () => {
    throw new SyntaxError('bad address');
  };
  answer(200, { redirect_url: 'https://' });
  auth.startSession('t', 60);
  assert.deepEqual(await statesDuring(signOut), ['starting', 'left', 'failed']);
  assert.equal(auth.getToken(), null);
  assign = working;
});

test('a slow gateway is given up on, and a late answer does not move the browser', async () => {
  const limit = new AbortController();
  const timeout = mock.method(AbortSignal, 'timeout', () => limit.signal);
  // Answers only when the wait is over, as a real fetch does.
  globalThis.fetch = (_path, init) =>
    new Promise((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(init.signal?.reason));
    });
  auth.startSession('t', 60);
  const states = await statesDuring(async () => {
    const done = signOut();
    assert.equal(auth.getToken(), null);
    assert.equal(getProviderSignOut(), 'starting');
    limit.abort();
    await done;
  });
  assert.deepEqual(timeout.mock.calls[0]?.arguments, [10_000]);
  assert.deepEqual(states, ['starting', 'failed']);
  assert.deepEqual(visited, []);
  timeout.mock.restore();
});

test('a gateway that stalls is given up on, before and in the middle of its answer', async () => {
  const stalls: ((response: ServerResponse) => void)[] = [
    () => {},
    (response) => {
      response.writeHead(200, { 'Content-Type': 'application/json' });
      response.write(`{"redirect_url":"${LOGOUT}"`);
    },
  ];
  const limit = AbortSignal.timeout.bind(AbortSignal);
  const timeout = mock.method(AbortSignal, 'timeout', () => limit(200));
  for (const stall of stalls) {
    const server = createServer((_request, response) => stall(response));
    await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
    const { port } = server.address() as AddressInfo;
    globalThis.fetch = (path, init) => realFetch(`http://127.0.0.1:${port}${String(path)}`, init);
    auth.startSession('t', 60);
    assert.deepEqual(await statesDuring(signOut), ['starting', 'failed']);
    assert.equal(auth.getToken(), null);
    assert.deepEqual(visited, []);
    server.closeAllConnections();
    server.close();
  }
  timeout.mock.restore();
});

test('only the button signs out at the provider', async () => {
  answer(401, { request_id: 'r' });
  const states = await statesDuring(async () => {
    auth.startSession('t', 60);
    auth.endSession('expired');

    auth.startSession('t', 60);
    await assert.rejects(api.alerts(), { status: 401 });

    auth.startSession('t', 60);
    (await secondTab('button')).endSession('signed_out');
    assert.equal(auth.getToken(), null);
  });
  assert.deepEqual(states, []);
  // The request of api.alerts().
  assert.equal(sent.length, 1);
  assert.notEqual(sent[0]?.path, '/enroll/logout');
  assert.notEqual(sent[0]?.path, RECORD);
  assert.deepEqual(visited, []);
});

test('the sign-out at the provider does not count as a change of the session', async () => {
  // App.tsx clears all loaded data on such a change, also the banner.
  answer(200, { redirect_url: LOGOUT });
  auth.startSession('t', 60);
  let told = 0;
  const stop = auth.subscribe(() => told++);
  await signOut();
  stop();
  assert.equal(told, 1);
});

/// The current history entry, with what React Router keeps in it.
const routerState = { usr: null, key: 'k1', idx: 3 };
let entry: unknown = routerState;
let replaceState = (state: unknown) => void (entry = structuredClone(state));
Object.defineProperty(globalThis, 'history', {
  value: {
    get state() {
      return entry;
    },
    replaceState: (state: unknown) => replaceState(state),
  },
  configurable: true,
});

/// What a page that is loaded afresh on the current entry knows.
const freshLoad = async (name: string) =>
  ((await import(`../src/lib/signIn.ts?${name}`)) as { getProviderSignOut: () => string })
    .getProviderSignOut();

async function leaveForProvider() {
  entry = routerState;
  answer(200, { redirect_url: LOGOUT });
  auth.startSession('t', 60);
  assert.deepEqual(await statesDuring(signOut), ['starting', 'left']);
  assert.deepEqual(visited, [LOGOUT]);
}

test('a page loaded afresh after Back knows that the browser went to the provider', async () => {
  await leaveForProvider();
  // The router's state is still there, and nothing but a number was added.
  const { pf_left, ...rest } = entry as Record<string, unknown>;
  assert.deepEqual(rest, routerState);
  assert.equal(typeof pf_left, 'number');
  assert.equal(await freshLoad('back'), 'left');

  // The provider sends the user to a new entry.
  entry = null;
  assert.equal(await freshLoad('returned'), 'idle');
});

test('a later sign-in or sign-out leaves no warning behind', async () => {
  await leaveForProvider();
  const marked = entry;

  // A sign-in that does not start keeps the warning.
  answer(503, { request_id: 'r' });
  await assert.rejects(startSignIn('/'), { failure: 'unavailable' });
  assert.equal(entry, marked);

  answer(200, { redirect_url: 'https://idp.example.mil/authorize' });
  await startSignIn('/');
  assert.deepEqual(entry, routerState);
  assert.equal(await freshLoad('signed-in'), 'idle');

  // Signed in from another entry: the old one is still marked.
  entry = marked;
  auth.startSession('t', 60);
  assert.equal(await freshLoad('session'), 'idle');
  auth.endSession('signed_out');
  assert.equal(await freshLoad('signed-out-again'), 'idle');
});

test('the entry is not marked when the browser stays', async () => {
  const working = assign;
  assign = () => {
    throw new SyntaxError('bad address');
  };
  entry = routerState;
  answer(200, { redirect_url: 'https://' });
  auth.startSession('t', 60);
  await signOut();
  assign = working;
  assert.equal(getProviderSignOut(), 'failed');
  assert.deepEqual(entry, routerState);
});

test('a browser that refuses to mark the entry still goes to the provider', async () => {
  const working = replaceState;
  replaceState = () => {
    throw new DOMException('too many calls', 'SecurityError');
  };
  await leaveForProvider();
  assert.equal(entry, routerState);
  replaceState = working;
});
