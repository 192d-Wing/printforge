import { Navigate, useLocation } from 'react-router-dom';
import { useSyncExternalStore, type ReactNode } from 'react';
import { getEndReason, getToken, subscribe } from '../lib/auth';

/// Wrap a route element with this to send users without a session to the
/// sign-in page, also when the session ends while the page is open.
/// The gateway is the real authority — this guard is about UX (don't
/// render a broken dashboard when there's no token), not security.
export default function RequireAuth({ children }: { children: ReactNode }) {
  const location = useLocation();
  const token = useSyncExternalStore(subscribe, getToken);
  if (!token) {
    // After a sign-out the next user may be somebody else, so don't pass on
    // the page: its address can hold an EDIPI.
    const state = getEndReason() === 'signed_out' ? null : { from: location };
    return <Navigate to="/login" replace state={state} />;
  }
  return <>{children}</>;
}
