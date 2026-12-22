import type { SignInError, SignInFailure } from '../lib/signIn';

const MESSAGES: Record<SignInFailure, string> = {
  not_configured:
    'Sign-in is not set up on this server. Contact your administrator.',
  unavailable: 'Sign-in is not available right now. Try again in a few minutes.',
  too_many: 'Too many sign-ins from your network. Wait a minute, then try again.',
  suspended: 'Your account is suspended. Contact your administrator.',
  cancelled: 'Sign-in was cancelled or refused by your identity provider.',
  failed: 'Sign-in failed. Try again.',
};

export default function SignInFailed({ error }: { error: SignInError }) {
  return (
    <div role="alert" className="mb-4 p-3 rounded bg-red-50 text-red-800 text-sm">
      {MESSAGES[error.failure] ?? MESSAGES.failed}
      {error.requestId && (
        <div className="mt-1 text-xs text-red-700">
          Reference: <span className="font-mono">{error.requestId}</span>
        </div>
      )}
    </div>
  );
}
