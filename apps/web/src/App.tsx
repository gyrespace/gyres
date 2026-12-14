import { createResource, createSignal, Match, Show, Switch } from "solid-js";

import { fetchCurrentUser, fetchGreeting, gmailAvailable, GOOGLE_SIGN_IN_URL, signOut } from "./api";
import GmailCard, { takeGmailNotice } from "./GmailCard";

/** Messages for the `auth_error` the sign-in callback redirects with. */
const AUTH_ERROR_MESSAGES: Record<string, string> = {
  access_denied: "Google sign-in was cancelled.",
  invalid_state: "That sign-in link expired. Please try again.",
  email_not_verified: "Your Google account's email address is not verified.",
  google_error: "Google sign-in failed. Please try again.",
  server_error: "Something went wrong on our side. Please try again.",
  rate_limited: "Too many sign-in attempts. Please wait a minute and try again.",
};

/** Reads `auth_error` once, then removes it from the address bar. */
function takeAuthError(): string | null {
  const url = new URL(window.location.href);
  const code = url.searchParams.get("auth_error");
  if (!code) return null;

  url.searchParams.delete("auth_error");
  window.history.replaceState(null, "", url);

  return AUTH_ERROR_MESSAGES[code] ?? "Sign-in failed. Please try again.";
}

export default function App() {
  const authError = takeAuthError();
  const gmailNotice = takeGmailNotice();
  const [offersGmail] = createResource(gmailAvailable);
  const [importGmail, setImportGmail] = createSignal(false);
  // With the box ticked, signing up goes straight on to Google's Gmail consent.
  const signInUrl = () => (importGmail() ? `${GOOGLE_SIGN_IN_URL}?then=gmail` : GOOGLE_SIGN_IN_URL);
  const [user, { refetch: refetchUser }] = createResource(fetchCurrentUser);

  const handleSignOut = async () => {
    await signOut();
    await refetchUser();
  };

  return (
    <main>
      <h1>gyre</h1>

      <Show when={authError}>
        <p class="error" role="alert">
          {authError}
        </p>
      </Show>

      <section class="card">
        <Switch>
          <Match when={user.loading}>
            <p>Loading…</p>
          </Match>
          <Match when={user.error}>
            <p class="error">Could not reach the server.</p>
          </Match>
          <Match when={user()}>
            {(signedIn) => (
              <div class="profile">
                <Show when={signedIn().avatar_url}>
                  {(src) => <img src={src()} alt="" width="64" height="64" referrerpolicy="no-referrer" />}
                </Show>
                <p class="name">{signedIn().name ?? signedIn().email}</p>
                <p class="email">{signedIn().email}</p>
                <button onClick={handleSignOut}>Sign out</button>
              </div>
            )}
          </Match>
          <Match when={user() === null}>
            <p>Create your gyre account with Google.</p>
            <Show when={offersGmail()}>
              <label class="import-choice">
                <input
                  type="checkbox"
                  checked={importGmail()}
                  onChange={(e) => setImportGmail(e.currentTarget.checked)}
                />
                <span>
                  <strong>Also import my Gmail emails</strong>
                  <span class="hint">
                    After you sign in, Google will ask you to let gyres read your mail and change its labels
                    (trash, star, read or unread). gyres never deletes mail permanently or sends mail, and
                    keeps what it stores encrypted. You can also do this later, or disconnect any time.
                  </span>
                </span>
              </label>
            </Show>
            <a class="google-button" href={signInUrl()}>
              <GoogleLogo />
              Sign up with Google
            </a>
            <p class="hint">Already have an account? The same button signs you in.</p>
          </Match>
        </Switch>
      </section>

      <Show when={user()}>
        <GmailCard notice={gmailNotice} />
      </Show>

      <Greeter />
    </main>
  );
}

function Greeter() {
  const [name, setName] = createSignal("");
  const [submitted, setSubmitted] = createSignal<string>();
  const [greeting] = createResource(submitted, fetchGreeting);

  return (
    <section>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setSubmitted(name());
        }}
      >
        <input
          placeholder="Your name"
          value={name()}
          onInput={(e) => setName(e.currentTarget.value)}
        />
        <button type="submit">Greet</button>
      </form>

      <Show when={!greeting.error} fallback={<p class="error">{(greeting.error as Error).message}</p>}>
        <p class="message">{greeting.loading ? "Loading…" : greeting()?.message}</p>
      </Show>
    </section>
  );
}

function GoogleLogo() {
  return (
    <svg viewBox="0 0 48 48" width="18" height="18" aria-hidden="true">
      <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
      <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
      <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
      <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
    </svg>
  );
}
