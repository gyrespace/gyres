import { createSignal, For, onMount, Show } from "solid-js";

import { fetchGmailMessages, GmailReconnectNeeded, type MessageSummary } from "./api";

/**
 * Gmail's snippets come with HTML entities encoded (`&amp;`, `&#39;`).
 * Decoded with an inert parser (DOMParser runs no scripts), and the result
 * is only ever shown as text.
 */
function decodeEntities(text: string): string {
  return new DOMParser().parseFromString(text, "text/html").documentElement.textContent ?? text;
}

/** `"Ada Lovelace" <ada@example.com>` → `Ada Lovelace`; else the address. */
function senderName(from: string): string {
  const match = from.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>\s*$/);
  if (!match) return from || "(unknown sender)";
  return match[1].trim() || match[2];
}

function shortDate(iso: string | null): string {
  if (!iso) return "";
  const date = new Date(iso);
  const today = new Date();
  return date.toDateString() === today.toDateString()
    ? date.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })
    : date.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

/** The connected mailbox's messages, newest first, a page at a time. */
export default function Inbox(props: { onReconnectNeeded: () => void }) {
  const [messages, setMessages] = createSignal<MessageSummary[]>([]);
  const [nextPage, setNextPage] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(false);
  const [failure, setFailure] = createSignal<string>();

  const load = async (pageToken?: string) => {
    setLoading(true);
    setFailure();
    try {
      const page = await fetchGmailMessages(pageToken);
      setMessages((shown) => [...shown, ...page.messages]);
      setNextPage(page.next_page_token);
    } catch (error) {
      if (error instanceof GmailReconnectNeeded) props.onReconnectNeeded();
      else setFailure((error as Error).message);
    } finally {
      setLoading(false);
    }
  };

  onMount(() => load());

  return (
    <section class="inbox" aria-label="Inbox">
      <h3>Inbox</h3>
      <ul>
        <For each={messages()}>
          {(message) => (
            <li classList={{ unread: message.unread }}>
              <span class="from" title={message.from}>
                {senderName(message.from)}
              </span>
              <span class="text">
                <span class="subject">{message.subject || "(no subject)"}</span>
                <span class="snippet"> — {decodeEntities(message.snippet)}</span>
              </span>
              <time datetime={message.received_at ?? undefined}>{shortDate(message.received_at)}</time>
            </li>
          )}
        </For>
      </ul>
      <Show when={!loading() && !failure() && messages().length === 0}>
        <p class="hint">No messages.</p>
      </Show>
      <Show when={loading()}>
        <p>Loading…</p>
      </Show>
      <Show when={failure()}>
        {(message) => (
          <p class="error">
            Could not load your mail: {message()}{" "}
            <button onClick={() => load(nextPage() ?? undefined)}>Try again</button>
          </p>
        )}
      </Show>
      <Show when={nextPage() && !loading()}>
        <button onClick={() => load(nextPage() ?? undefined)}>Load more</button>
      </Show>
    </section>
  );
}
