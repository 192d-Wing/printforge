import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import SignInFailed from '../components/SignInFailed';
import { CALLBACK_PATH, finishSignIn, type SignInError } from '../lib/signIn';

/// Where the identity provider sends the user back to.
export default function LoginCallback() {
  const navigate = useNavigate();
  const [search] = useState(() => window.location.search);
  const [error, setError] = useState<SignInError | null>(null);

  useEffect(() => {
    // Keep the code out of the browser's history.
    window.history.replaceState(window.history.state, '', CALLBACK_PATH);
    let shown = true;
    finishSignIn(search).then(
      (page) => shown && navigate(page, { replace: true }),
      (e: SignInError) => shown && setError(e),
    );
    return () => {
      shown = false;
    };
  }, [navigate, search]);

  return (
    <main className="min-h-screen flex items-center justify-center bg-slate-100 p-4">
      <div className="bg-white rounded shadow p-6 w-full max-w-lg">
        <h1 className="text-xl font-bold mb-4">PrintForge Admin</h1>
        {error ? (
          <>
            <SignInFailed error={error} />
            <Link
              to="/login"
              replace
              className="block w-full text-center bg-slate-900 text-white py-2 rounded hover:bg-slate-800"
            >
              Back to sign-in
            </Link>
          </>
        ) : (
          <p role="status" className="text-slate-600">
            Signing you in…
          </p>
        )}
      </div>
    </main>
  );
}
