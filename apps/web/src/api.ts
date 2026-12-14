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
  | { connected: true; email: string; connected_at: string; needs_reconnect: boolean };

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
