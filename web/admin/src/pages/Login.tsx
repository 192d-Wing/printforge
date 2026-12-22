import { useMutation, useQuery } from '@tanstack/react-query';
import { Navigate, useLocation, type Location } from 'react-router-dom';
import SignInFailed from '../components/SignInFailed';
import { getEndReason, getToken } from '../lib/auth';
import { fetchBanner, startSignIn, type SignInError } from '../lib/signIn';

type LocationState = { from?: Location } | null;

/// The notice and consent banner (NIST AC-8). Accepting it is what starts the
/// sign-in, so nobody gets past it unseen.
export default function Login() {
  const from = (useLocation().state as LocationState)?.from;
  const returnTo = from ? from.pathname + from.search : '/';

  const banner = useQuery({
    queryKey: ['banner'],
    queryFn: fetchBanner,
    retry: false,
    staleTime: Infinity,
  });
  const signIn = useMutation<string, SignInError>({
    mutationFn: () => startSignIn(returnTo),
    onSuccess: (url) => window.location.assign(url),
  });

  if (getToken()) return <Navigate to={returnTo} replace />;

  const ended = getEndReason();
  const error = signIn.error ?? (banner.error as SignInError | null);
  return (
    <main className="min-h-screen flex items-center justify-center bg-slate-100 p-4">
      <div className="bg-white rounded shadow p-6 w-full max-w-2xl">
        <h1 className="text-xl font-bold mb-4">PrintForge Admin</h1>
        {ended === 'expired' && (
          <p role="status" className="mb-4 p-3 rounded bg-yellow-50 text-yellow-900 text-sm">
            Your session has ended. Sign in again to continue.
          </p>
        )}
        {ended === 'signed_out' && (
          <p role="status" className="mb-4 p-3 rounded bg-blue-50 text-blue-900 text-sm">
            You are signed out of PrintForge in this browser. You may still be signed in at your
            identity provider: on a shared computer, also close the browser and
            remove your CAC.
          </p>
        )}
        {error && <SignInFailed error={error} />}
        {banner.isPending && <p className="text-slate-600">Loading…</p>}
        {banner.isError && (
          <button
            onClick={() => void banner.refetch()}
            className="w-full border border-slate-300 py-2 rounded hover:bg-slate-50"
          >
            Try again
          </button>
        )}
        {banner.data && (
          <>
            <h2 className="font-semibold mb-2">{banner.data.title}</h2>
            <p className="text-sm text-slate-700 whitespace-pre-line max-h-96 overflow-auto">
              {banner.data.text}
            </p>
            <button
              onClick={() => signIn.mutate()}
              // Stays off after success, while the browser leaves the page.
              disabled={signIn.isPending || signIn.isSuccess}
              className="mt-4 w-full bg-slate-900 text-white py-2 rounded hover:bg-slate-800 disabled:opacity-50"
            >
              {banner.data.accept_label}
            </button>
          </>
        )}
      </div>
    </main>
  );
}
