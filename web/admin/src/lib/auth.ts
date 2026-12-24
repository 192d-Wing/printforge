// The session: a PrintForge JWT that the gateway issues after sign-in.
//
// It is kept in sessionStorage, which belongs to one tab and survives a reload.
// A browser that restores closed tabs can bring it back, until it expires. It is
// never written to localStorage, where it would outlive the browser and be
// shared by every tab. Scripts on this page can read it, which is why the
// build adds a Content-Security-Policy (see vite.config.ts).

const SESSION_KEY = 'pf_session';

/// How often somebody signed out in this browser. In localStorage, so that a
/// tab that was closed or unloaded at the time finds out when it loads again.
const SIGN_OUTS_KEY = 'pf_sign_outs';

/// Written by versions that asked for a pasted token.
const OLD_TOKEN_KEY = 'pf_admin_token';

/// Why the last session ended. Shown on the sign-in page.
export type EndReason = 'signed_out' | 'expired';

interface Session {
  token: string;
  /// Milliseconds since the epoch.
  expiresAt: number;
  /// The number of sign-outs when the session started.
  signOuts: number;
}

let session: Session | null = load();
let endReason: EndReason | null = null;
let expiryTimer: ReturnType<typeof setTimeout> | undefined;
const listeners = new Set<() => void>();

// Signing out ends the session in every open tab. The message holds no token.
const signOutChannel = new BroadcastChannel('pf_sign_out');
signOutChannel.onmessage = () => close('signed_out');

watchExpiry();

function load(): Session | null {
  try {
    localStorage.removeItem(OLD_TOKEN_KEY);
    const stored = JSON.parse(sessionStorage.getItem(SESSION_KEY) ?? 'null') as Session | null;
    if (
      typeof stored?.token === 'string' &&
      typeof stored.expiresAt === 'number' &&
      stored.signOuts === countSignOuts()
    ) {
      return stored;
    }
    sessionStorage.removeItem(SESSION_KEY);
  } catch {
    // Storage is blocked or its content is not ours: sign in again.
  }
  return null;
}

/// Changes with every sign-out, in any tab.
export function countSignOuts(): number {
  try {
    return Number(localStorage.getItem(SIGN_OUTS_KEY)) || 0;
  } catch {
    return 0;
  }
}

function watchExpiry(): void {
  clearTimeout(expiryTimer);
  if (session) {
    expiryTimer = setTimeout(() => endSession('expired'), session.expiresAt - Date.now());
  }
}

function changed(): void {
  watchExpiry();
  listeners.forEach((listener) => listener());
}

/// Be told when a session starts or ends. Returns the way to stop.
export function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/// The token to send, or null when nobody is signed in.
export function getToken(): string | null {
  // Timers can be late, for example after the computer was asleep.
  return session && session.expiresAt > Date.now() ? session.token : null;
}

export function getEndReason(): EndReason | null {
  return endReason;
}

export function startSession(token: string, expiresInSecs: number): void {
  session = { token, expiresAt: Date.now() + expiresInSecs * 1000, signOuts: countSignOuts() };
  endReason = null;
  try {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
  } catch {
    // The session then lasts until the next reload.
  }
  changed();
}

export function endSession(reason: EndReason): void {
  if (reason === 'signed_out') {
    try {
      localStorage.setItem(SIGN_OUTS_KEY, String(countSignOuts() + 1));
    } catch {
      // Tabs that are loaded still get the message.
    }
    signOutChannel.postMessage(null);
  }
  close(reason);
}

function close(reason: EndReason): void {
  if (!session) return;
  session = null;
  endReason = reason;
  try {
    sessionStorage.removeItem(SESSION_KEY);
  } catch {
    // Nothing was stored either.
  }
  changed();
}

/// Best-effort decode of the JWT payload for display (name, roles). We
/// DO NOT verify the signature client-side — the gateway is the authority
/// on every request. This is purely cosmetic: show the caller who they
/// are logged in as.
export interface DecodedClaims {
  sub?: string;
  roles?: string[];
  exp?: number;
}

export function decodeClaims(token: string): DecodedClaims | null {
  try {
    const [, payload] = token.split('.');
    if (!payload) return null;
    const padded = payload + '='.repeat((4 - (payload.length % 4)) % 4);
    const json = atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
    return JSON.parse(json) as DecodedClaims;
  } catch {
    return null;
  }
}
