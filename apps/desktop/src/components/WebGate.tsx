import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { LogIn } from "lucide-react";
import { SIGNED_OUT, errorMessage, isWeb, reopenEvents, web, type WebSession } from "../api";

/**
 * The web version's sign-in, around everything that talks to the service.
 * Inside the native app there is nothing to sign in to: it is let straight
 * through.
 */
export function WebGate({ children }: { children: ReactNode }) {
  return isWeb ? <SessionGate>{children}</SessionGate> : <>{children}</>;
}

function SessionGate({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<WebSession | null>(null);
  const [error, setError] = useState<string | null>(null);

  const check = useCallback(async () => {
    try {
      setSession(await web.session());
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    void check();
    const signedOut = () => void check();
    window.addEventListener(SIGNED_OUT, signedOut);
    return () => window.removeEventListener(SIGNED_OUT, signedOut);
  }, [check]);

  if (session?.signed_in) return <>{children}</>;
  return (
    <div className="gate">
      <div className="gate-card">
        <span className="about-tile gate-tile" aria-hidden="true">
          <img className="about-logo" src="/logo.png" alt="" />
        </span>
        <h1 className="gate-title">Captun</h1>
        {session === null ? (
          <p className="gate-text" role={error ? "alert" : undefined}>
            {error ?? "Connecting…"}
          </p>
        ) : session.setup_needed ? (
          session.can_set_up ? (
            <SetUp session={session} onDone={() => void signedIn(check)} />
          ) : (
            <p className="gate-text">
              No admin password has been set yet. Open this page in a browser on the computer Captun runs on to choose one,
              or start Captun's web version with <code>CAPTUN_WEB_PASSWORD</code> set.
            </p>
          )
        ) : (
          <SignIn onDone={() => void signedIn(check)} />
        )}
      </div>
    </div>
  );
}

async function signedIn(check: () => Promise<void>) {
  await check();
  reopenEvents();
}

function SignIn({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await web.login(password);
      onDone();
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };
  return (
    <form className="gate-form" onSubmit={(e) => void submit(e)}>
      <p className="gate-text">Sign in to manage Captun.</p>
      <label className="field">
        <span className="field-label">Admin password</span>
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" autoFocus />
      </label>
      {error && (
        <p className="field-error" role="alert">
          {error}
        </p>
      )}
      <button className="button button-primary" type="submit" disabled={busy || password === ""}>
        <LogIn size={14} aria-hidden="true" /> Sign in
      </button>
    </form>
  );
}

function SetUp({ session, onDone }: { session: WebSession; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const short = password.length > 0 && [...password].length < session.min_password;
  const differ = again.length > 0 && again !== password;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await web.setUp(password);
      onDone();
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };
  return (
    <form className="gate-form" onSubmit={(e) => void submit(e)}>
      <p className="gate-text">
        Choose the admin password for Captun's web version. Anyone who manages Captun from a browser, here or on another device,
        signs in with it.
      </p>
      <label className="field">
        <span className="field-label">Admin password</span>
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" autoFocus />
        {short && <span className="field-error">Use at least {session.min_password} characters.</span>}
      </label>
      <label className="field">
        <span className="field-label">The same again</span>
        <input type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" />
        {differ && <span className="field-error">The two are not the same.</span>}
      </label>
      {error && (
        <p className="field-error" role="alert">
          {error}
        </p>
      )}
      <button className="button button-primary" type="submit" disabled={busy || short || differ || password === "" || again !== password}>
        Set password and sign in
      </button>
    </form>
  );
}
