import { createResource, createSignal, Show } from "solid-js";

type Greeting = { message: string };
type ErrorResponse = { message: string };

async function fetchGreeting(name: string): Promise<Greeting> {
  const query = name.trim() ? `?name=${encodeURIComponent(name)}` : "";
  const res = await fetch(`/api/greetings${query}`);

  if (!res.ok) {
    const body = (await res.json()) as ErrorResponse;
    throw new Error(body.message);
  }

  return res.json();
}

export default function App() {
  const [name, setName] = createSignal("");
  const [submitted, setSubmitted] = createSignal("");
  const [greeting] = createResource(submitted, fetchGreeting);

  return (
    <main>
      <h1>gyre</h1>
      <p>Rust + Axum backend, SolidJS frontend.</p>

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

      <Show
        when={!greeting.error}
        fallback={<p class="error">{(greeting.error as Error).message}</p>}
      >
        <p class="message">{greeting.loading ? "Loading…" : greeting()?.message}</p>
      </Show>
    </main>
  );
}
