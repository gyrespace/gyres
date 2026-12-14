import { createResource, createSignal, Match, Show, Switch } from "solid-js";

import Inbox from "./Inbox";
import { disconnectGmail, fetchGmailAccount, GMAIL_CONNECT_URL, type GmailAccount } from "./api";

type Connected = Extract<GmailAccount, { connected: true }>;

/** Messages for the `gmail` / `gmail_error` the connect callback redirects with. */
const GMAIL_MESSAGES: Record<string, string> = {
  connected: "Gmail is connected.",
  access_denied: "Connecting Gmail was cancelled.",
  not_granted: "Gmail wasn't connected: the Gmail permission was unticked on Google's screen.",
  no_refresh_token: "Google didn't allow ongoing access. Please try connecting again.",
  invalid_state: "That connect link expired. Please try again.",
  not_signed_in: "Sign in first, then connect Gmail.",
  google_error: "Connecting Gmail failed at Google. Please try again.",
  server_error: "Something went wrong on our side. Please try again.",
};

/** Reads `gmail` or `gmail_error` once, then removes it from the address bar. */
export function takeGmailNotice(): { text: string; error: boolean } | null {
  const url = new URL(window.location.href);
  const ok = url.searchParams.get("gmail");
  const error = url.searchParams.get("gmail_error");
  if (!ok && !error) return null;

  url.searchParams.delete("gmail");
  url.searchParams.delete("gmail_error");
  window.history.replaceState(null, "", url);

  if (error) return { text: GMAIL_MESSAGES[error] ?? "Connecting Gmail failed.", error: true };
  return { text: GMAIL_MESSAGES[ok ?? ""] ?? "Gmail updated.", error: false };
}

/** Connect, show or disconnect the signed-in user's Gmail. Hidden when off. */
export default function GmailCard(props: {
  notice: { text: string; error: boolean } | null;
  /** Just signed up: ask whether to import their mail. */
  offerImport?: boolean;
}) {
  const [account, { refetch }] = createResource(fetchGmailAccount);
  const [busy, setBusy] = createSignal(false);
  const [failure, setFailure] = createSignal<string>();
  const [offerDismissed, setOfferDismissed] = createSignal(false);
  const offering = () => props.offerImport === true && !offerDismissed();
  const connected = (): Connected | undefined => {
    const current = account();
    return current?.connected ? current : undefined;
  };

  const handleDisconnect = async () => {
    setBusy(true);
    setFailure();
    try {
      await disconnectGmail();
      await refetch();
    } catch (error) {
      setFailure((error as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Show when={account() !== null}>
      <section class="card gmail">
        <h2>Gmail</h2>
        <Show when={props.notice}>
          {(notice) => (
            <p class={notice().error ? "error" : "notice"} role="status">
              {notice().text}
            </p>
          )}
        </Show>
        <Switch>
          <Match when={account.loading}>
            <p>Loading…</p>
          </Match>
          <Match when={account.error}>
            <p class="error">Could not load your Gmail connection.</p>
          </Match>
          <Match when={connected()}>
            {(mailbox) => (
              <>
                <p>
                  Connected: <strong>{mailbox().email}</strong>
                </p>
                <Show when={mailbox().needs_reconnect}>
                  <p class="error">Google no longer accepts gyres' access. Connect again to continue.</p>
                  <a class="google-button" href={GMAIL_CONNECT_URL}>
                    Connect again
                  </a>
                </Show>
                <Show when={!mailbox().needs_reconnect}>
                  <Inbox onReconnectNeeded={refetch} />
                </Show>
                <button onClick={handleDisconnect} disabled={busy()}>
                  Disconnect Gmail
                </button>
                <p class="hint">
                  Disconnecting deletes everything gyres stored from this mailbox and gives the access
                  back to Google.
                </p>
              </>
            )}
          </Match>
          <Match when={account()?.connected === false && offering()}>
            <div class="welcome" role="dialog" aria-labelledby="import-title">
              <h3 id="import-title">Welcome to gyres! Import your emails?</h3>
              <p>
                gyres can show your Gmail inbox here. If you'd like that, Google will ask you to let gyres{" "}
                <strong>read your mail and change its labels</strong> (move to trash, star, mark read or
                unread). This is separate from your sign-up: you can skip it now and connect any time.
              </p>
              <p class="hint">
                gyres never deletes mail permanently, never sends mail, and changes nothing unless you ask.
                Mail is read from Gmail when you view it, and what gyres keeps is encrypted. Disconnecting
                deletes it and gives the access back to Google.
              </p>
              <div class="actions">
                <a class="google-button" href={GMAIL_CONNECT_URL}>
                  Import my emails
                </a>
                <button onClick={() => setOfferDismissed(true)}>Not now</button>
              </div>
            </div>
          </Match>
          <Match when={account()?.connected === false}>
            <p>Connect your Gmail to read your mail in gyres.</p>
            <p class="hint">
              Google will ask you to let gyres <strong>read your mail and change its labels</strong>{" "}
              (move to trash, star, mark read or unread). gyres never deletes mail permanently, never
              sends mail, and changes nothing unless you ask. What it stores is encrypted. You can
              disconnect at any time.
            </p>
            <a class="google-button" href={GMAIL_CONNECT_URL}>
              Connect Gmail
            </a>
          </Match>
        </Switch>
        <Show when={failure()}>
          {(message) => <p class="error">{message()}</p>}
        </Show>
      </section>
    </Show>
  );
}
