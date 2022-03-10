import { useState } from "react";

interface Props {
  error: string | null;
  onSubmit: (token: string) => void;
}

export function TokenGate({ error, onSubmit }: Props): JSX.Element {
  const [value, setValue] = useState("");
  return (
    <section className="token-gate" aria-label="API token">
      <h2>API token required</h2>
      <p>
        This deployment protects /api with SENTINEL_API_TOKEN. Paste the token to connect the
        dashboard. It is kept in sessionStorage and sent as an Authorization header, never in a
        URL.
      </p>
      {error ? (
        <p className="token-error" role="alert">
          {error}
        </p>
      ) : null}
      <form
        onSubmit={(event) => {
          event.preventDefault();
          const trimmed = value.trim();
          if (trimmed !== "") {
            onSubmit(trimmed);
          }
        }}
      >
        <input
          type="password"
          value={value}
          onChange={(event) => setValue(event.target.value)}
          aria-label="API bearer token"
          autoComplete="off"
          spellCheck={false}
        />
        <button type="submit" disabled={value.trim() === ""}>
          Connect
        </button>
      </form>
    </section>
  );
}
