export type User = {
  id: string;
  email: string;
  name: string | null;
  avatar_url: string | null;
  created_at: string;
};

export type Greeting = { message: string };

type ErrorResponse = { message: string };

async function errorMessage(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as ErrorResponse;
    return body.message;
  } catch {
    return `HTTP ${res.status}`;
  }
}

/** The signed-in user, or null when signed out. */
export async function fetchCurrentUser(): Promise<User | null> {
  const res = await fetch("/api/auth/me");

  if (res.status === 401) return null;
  if (!res.ok) throw new Error(await errorMessage(res));

  return res.json();
}

export async function signOut(): Promise<void> {
  const res = await fetch("/api/auth/logout", { method: "POST" });
  if (!res.ok) throw new Error(await errorMessage(res));
}

export async function fetchGreeting(name: string): Promise<Greeting> {
  const query = name.trim() ? `?name=${encodeURIComponent(name)}` : "";
  const res = await fetch(`/api/greetings${query}`);

  if (!res.ok) throw new Error(await errorMessage(res));

  return res.json();
}

/** Full-page navigation: the server redirects to Google. */
export const GOOGLE_SIGN_IN_URL = "/api/auth/google/start";

/** The user's connected Gmail mailbox. */
export type GmailAccount =
  | { connected: false }
  | {
      connected: true;
      email: string;
      connected_at: string;
      needs_reconnect: boolean;
      /** Not the Google account the user signed in with: never read, only disconnected. */
      wrong_account: boolean;
    };

/** Where the browser goes to connect Gmail (a full-page navigation). */
export const GMAIL_CONNECT_URL = "/api/gmail/connect";

/**
 * The user's Gmail connection, or `null` when this server doesn't offer
 * Gmail (the routes aren't mounted, so they answer 404).
 */
export async function fetchGmailAccount(): Promise<GmailAccount | null> {
  const res = await fetch("/api/gmail/account");

  if (res.status === 404) return null;
  if (!res.ok) throw new Error(await errorMessage(res));

  return res.json();
}

/** Disconnects Gmail: gyres deletes what it stored and gives the access back. */
export async function disconnectGmail(): Promise<void> {
  const res = await fetch("/api/gmail/account", { method: "DELETE" });
  if (!res.ok && res.status !== 404) throw new Error(await errorMessage(res));
}

/** One message in the inbox list: metadata only, read live from Gmail. */
export type MessageSummary = {
  id: string;
  thread_id: string;
  from: string;
  subject: string;
  /** Plain text with HTML entities encoded, as Gmail sends it. */
  snippet: string;
  received_at: string | null;
  unread: boolean;
};

export type MessagePage = { messages: MessageSummary[]; next_page_token: string | null };

/** Thrown when Google no longer accepts gyres' access: connect again. */
export class GmailReconnectNeeded extends Error {}

/** One page of the user's mailbox, newest first. */
export async function fetchGmailMessages(pageToken?: string): Promise<MessagePage> {
  const query = pageToken ? `?page_token=${encodeURIComponent(pageToken)}` : "";
  const res = await fetch(`/api/gmail/messages${query}`);

  if (res.status === 409) throw new GmailReconnectNeeded(await errorMessage(res));
  if (!res.ok) throw new Error(await errorMessage(res));

  return res.json();
}

/**
 * Whether this server offers Gmail, asked before signing in: the Gmail
 * routes answer 401 (signed out) when they exist, and 404 when Gmail is off.
 */
export async function gmailAvailable(): Promise<boolean> {
  const res = await fetch("/api/gmail/account");
  return res.status !== 404;
}
