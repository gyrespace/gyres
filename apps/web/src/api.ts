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
