// Sign-in through the gateway and the identity provider:
//
// 1. The user accepts the banner. The gateway answers with the provider's
//    address and sets a cookie that ties the sign-in to this browser.
// 2. The provider sends the user back to CALLBACK_PATH with a one-time code.
// 3. This page posts the code to the gateway and gets a session token.
//
// The cookie only works if the gateway answers on the same origin as this page.

import { startSession } from './auth.ts';

/// Must match the redirect URI that the provider and the gateway know.
export const CALLBACK_PATH = '/login/callback';

const RETURN_KEY = 'pf_return_to';

export interface Banner {
  title: string;
  text: string;
  accept_label: string;
}

export type SignInFailure =
  | 'not_configured'
  | 'unavailable'
  | 'too_many'
  | 'suspended'
  | 'cancelled'
  | 'failed';

export class SignInError extends Error {
  failure: SignInFailure;
  /// Lets an administrator find the attempt in the gateway's log.
  requestId: string | undefined;

  constructor(failure: SignInFailure, requestId?: string) {
    super(failure);
    this.failure = failure;
    this.requestId = requestId;
  }
}

async function call<T>(path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: {
        Accept: 'application/json',
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new SignInError('unavailable');
  }
  const answer = (await response.json().catch(() => null)) as unknown;
  if (response.ok && answer !== null) return answer as T;

  const requestId = (answer as { request_id?: string } | null)?.request_id;
  // Some web servers answer unknown paths with this page instead of a 404.
  if (response.ok || response.status === 404) throw new SignInError('not_configured', requestId);
  if (response.status === 403) throw new SignInError('suspended', requestId);
  if (response.status === 429) throw new SignInError('too_many', requestId);
  if (response.status >= 500) throw new SignInError('unavailable', requestId);
  throw new SignInError('failed', requestId);
}

/// The notice that has to be shown before anybody signs in (NIST AC-8).
export function fetchBanner(): Promise<Banner> {
  return call<Banner>('/enroll/banner');
}

/// Start a sign-in after the user accepted the banner. Returns the provider's
/// address. `returnTo` is the page to open afterwards.
export async function startSignIn(returnTo: string): Promise<string> {
  const { redirect_url } = await call<{ redirect_url: string }>('/enroll/login', {
    banner_accepted: true,
  });
  try {
    sessionStorage.setItem(RETURN_KEY, returnTo);
  } catch {
    // The user then lands on the first page.
  }
  return redirect_url;
}

let running: { search: string; result: Promise<string> } | undefined;

/// Finish a sign-in with the query string that the provider added. Returns the
/// page to open.
///
/// A code works only once, so asking again for the same answer returns the
/// first result. React does that in development.
export function finishSignIn(search: string): Promise<string> {
  if (running?.search !== search) running = { search, result: finish(search) };
  return running.result;
}

async function finish(search: string): Promise<string> {
  const params = new URLSearchParams(search);
  const state = params.get('state');
  if (!state) throw new SignInError('failed');

  const answer: Record<string, string> = { state };
  for (const name of ['code', 'error', 'iss']) {
    const value = params.get(name);
    if (value !== null) answer[name] = value;
  }
  // The gateway is also told about refusals, because it records them.
  let session: { access_token: string; expires_in: number };
  try {
    session = await call('/enroll/callback/oidc', answer);
  } catch (e) {
    if (params.get('error') === 'access_denied' && (e as SignInError).failure === 'failed') {
      throw new SignInError('cancelled', (e as SignInError).requestId);
    }
    throw e;
  }
  startSession(session.access_token, session.expires_in);
  return takeReturnTo();
}

function takeReturnTo(): string {
  let path: string | null = null;
  try {
    path = sessionStorage.getItem(RETURN_KEY);
    sessionStorage.removeItem(RETURN_KEY);
  } catch {
    // Use the first page.
  }
  // Only a page of this application.
  return path && /^\/(?![/\\])/.test(path) && !path.startsWith('/login') ? path : '/';
}
