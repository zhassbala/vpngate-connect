import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import type { ListResponse, Phase, Preferences, Session } from "./types";

const emptyDirectory: ListResponse = {
  rows: [], lastHostId: null, fetchedAt: null, error: null, refreshing: true,
};
const idle: Session = {
  revision: 0, operationId: "", phase: "disconnected", relay: null, connectedAt: null, issue: null,
};
const defaultPreferences: Preferences = {
  appearance: "system", notifications: "issues-only", launchAtLogin: false,
  directorySources: [],
};

const labels: Record<Phase, string> = {
  disconnected: "Disconnected",
  connecting: "Connecting…",
  connected: "Connected",
  reconnecting: "Reconnecting…",
  disconnecting: "Disconnecting…",
  failed: "Connection failed",
  unavailable: "VPN status unavailable",
  preview: "Directory Preview",
};

function useDesktopState<T>(command: string, event: string, initial: T, keepNewer?: (current: T, next: T) => T) {
  const [value, setValue] = useState(initial);
  useEffect(() => {
    let active = true;
    let received = false;
    let unsubscribe: undefined | (() => void);
    async function start() {
      const stop = await listen<T>(event, ({ payload }) => {
        if (!active) return;
        received = true;
        setValue((current) => keepNewer?.(current, payload) ?? payload);
      });
      if (!active) {
        stop();
        return;
      }
      unsubscribe = stop;
      const result = await invoke<T>(command);
      if (active && (!received || keepNewer)) {
        setValue((current) => keepNewer?.(current, result) ?? result);
      }
    }
    void start().catch((error) => console.error(command, error));
    return () => {
      active = false;
      unsubscribe?.();
    };
  }, [command, event, keepNewer]);
  return value;
}

function newestSession(current: Session, next: Session) {
  return next.revision >= current.revision ? next : current;
}

export function App() {
  const preferences = useDesktopState("preferences", "preferences://changed", defaultPreferences);
  useEffect(() => {
    document.documentElement.dataset.theme = preferences.appearance;
  }, [preferences.appearance]);

  const settings = new URLSearchParams(window.location.search).get("window") === "settings";
  return settings ? <Settings preferences={preferences} /> : <RelayBrowser />;
}

function RelayBrowser() {
  const directory = useDesktopState("list", "directory://updated", emptyDirectory);
  const session = useDesktopState("status", "status://changed", idle, newestSession);
  const [country, setCountry] = useState("");
  const [selected, setSelected] = useState<string>();
  const [actionError, setActionError] = useState("");
  const listRef = useRef<HTMLDivElement>(null);

  const countries = useMemo(() => {
    const groups = new Map(directory.rows.map((row) => [row.countryCode, row.countryName]));
    return [...groups].sort((left, right) => left[1].localeCompare(right[1]));
  }, [directory.rows]);
  const countryCode = countries.some(([code]) => code === country) ? country : "";
  const visible = useMemo(() => directory.rows.filter((row) => !countryCode || row.countryCode === countryCode),
    [countryCode, directory.rows]);
  const activeIndex = visible.findIndex((row) => row.id === selected);
  const activeRow = visible[activeIndex];
  const busy = ["connecting", "reconnecting", "disconnecting"].includes(session.phase);
  const connected = session.phase === "connected";
  const preview = session.phase === "preview";
  const canConnect = !preview && !busy && session.phase !== "unavailable";
  const canDisconnect = connected || session.phase === "reconnecting" || session.phase === "unavailable";
  const info = actionError || session.issue?.detail || directory.error;
  const age = useCacheAge(directory.fetchedAt);

  function run(command: string, args?: Record<string, string | null>) {
    setActionError("");
    void invoke(command, args).catch((error: unknown) => setActionError(String(error)));
  }

  function activate(id: string) {
    if (canConnect && (!connected || session.relay?.id !== id)) run("connect", { id });
  }

  function navigate(event: KeyboardEvent<HTMLDivElement>) {
    const key = event.key;
    if (key === "Enter" || key === " ") {
      if (activeRow) activate(activeRow.id);
      event.preventDefault();
      return;
    }
    const index = key === "ArrowDown" ? Math.min(activeIndex + 1, visible.length - 1)
      : key === "ArrowUp" ? Math.max(activeIndex - 1, 0)
      : key === "Home" ? 0
      : key === "End" ? visible.length - 1
      : null;
    if (index === null || !visible[index]) return;
    event.preventDefault();
    setSelected(visible[index].id);
    document.getElementById(`relay-${index}`)?.scrollIntoView({ block: "nearest" });
  }

  return (
    <main className="browser" aria-label="VPN relay browser">
      <section className="connection" aria-label="VPN status">
        <div className="connection-copy" aria-live="polite">
          <span className={`indicator ${session.phase}`} aria-hidden="true" />
          <div className="connection-text">
            <strong>{labels[session.phase]}</strong>
            {preview && <span>VPN connections require a Developer ID build.</span>}
            {session.relay && <span>{session.relay.country} · {session.relay.hostname}</span>}
          </div>
        </div>
        {session.phase === "connecting" &&
          <button onClick={() => run("disconnect")}>Cancel</button>}
        {canDisconnect &&
          <button onClick={() => run("disconnect")}>{session.phase === "unavailable" ? "Stop VPN" : "Disconnect"}</button>}
      </section>

      <section className="directory" aria-label="Directory">
        <div className="toolbar">
          <label className="country-picker">
            <span className="sr-only">Filter by country</span>
            <select value={countryCode} onChange={(event) => {
              setCountry(event.target.value);
              setSelected(undefined);
              listRef.current?.scrollTo(0, 0);
            }}>
              <option value="">All Countries</option>
              {countries.map(([code, name]) => <option key={code} value={code}>{name}</option>)}
            </select>
          </label>
          <button className="quiet refresh" onClick={() => run("refresh")} disabled={directory.refreshing}>
            {directory.refreshing ? "Refreshing…" : "Refresh"}
          </button>
        </div>

        <div className="list-heading" aria-hidden="true"><span>Relay</span><span>Ping</span></div>
        {visible.length > 0 ? (
          <div className="relay-list" ref={listRef} tabIndex={0} role="listbox" aria-label="Relays"
            aria-activedescendant={activeIndex >= 0 ? `relay-${activeIndex}` : undefined}
            onKeyDown={navigate}>
            {visible.map((row, index) => (
              <div
                className="relay-row"
                key={row.id}
                id={`relay-${index}`}
                role="option"
                aria-selected={row.id === selected}
                onClick={() => {
                  setSelected(row.id);
                  listRef.current?.focus({ preventScroll: true });
                }}
                onDoubleClick={() => activate(row.id)}
              >
                <span className="country-code" aria-hidden="true">{row.countryCode}</span>
                <span className="relay-name">
                  <strong>{row.countryName}</strong>
                  <span>{row.hostname}</span>
                </span>
                {connected && session.relay?.id === row.id &&
                  <span className="relay-active" aria-label="Connected" />}
                <span className="ping" title="VPN Gate directory ping">
                  {row.pingMs == null ? <span aria-label="Ping unavailable">—</span> : `${row.pingMs} ms`}
                </span>
              </div>
            ))}
          </div>
        ) : (
          <div className="empty" role="status">
            <strong>{directory.refreshing ? "Fetching relays…" : "Directory unavailable"}</strong>
            {directory.error && !directory.refreshing && <span>Try refreshing the directory.</span>}
          </div>
        )}
      </section>

      <footer className="browser-footer">
        <div className="directory-note">
          {age && <span>{age}</span>}
          {info && (
            <details key={info}>
              <summary>Details</summary>
              <p>{info}</p>
            </details>
          )}
        </div>
        {!preview && <div className="actions">
          {!connected && <button disabled={!canConnect || visible.length === 0}
            onClick={() => run("connect_fastest", { countryCode: countryCode || null })}>Quick Connect</button>}
          <button className="primary"
            disabled={!canConnect || !activeRow || (connected && session.relay?.id === activeRow.id)}
            onClick={() => activeRow && activate(activeRow.id)}>
            {connected ? "Switch Relay" : "Connect"}
          </button>
        </div>}
      </footer>
    </main>
  );
}

function useCacheAge(fetchedAt: number | null) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000);
    return () => window.clearInterval(timer);
  }, []);
  if (fetchedAt === null) return null;
  const minutes = Math.max(0, Math.floor((now / 1_000 - fetchedAt) / 60));
  if (minutes < 1) return "Updated just now";
  if (minutes < 60) return `Updated ${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  return `Cached · ${hours < 24 ? `${hours}h` : `${Math.floor(hours / 24)}d`} old`;
}

function Settings({ preferences }: { preferences: Preferences }) {
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  async function update(patch: Partial<Omit<Preferences, "directorySources">>) {
    setSaving(true);
    setError("");
    try {
      const { appearance, notifications, launchAtLogin } = preferences;
      await invoke("set_preferences", { appearance, notifications, launchAtLogin, ...patch });
    } catch (problem) {
      setError(String(problem));
    } finally {
      setSaving(false);
    }
  }

  return (
    <main className="settings" aria-label="Settings">
      <section className="settings-section" aria-label="General">
        <label className="setting-row">
          <span>Appearance</span>
          <select value={preferences.appearance} disabled={saving}
            onChange={(event) => void update({ appearance: event.target.value as Preferences["appearance"] })}>
            <option value="system">System</option>
            <option value="light">Light</option>
            <option value="dark">Dark</option>
          </select>
        </label>
        <label className="setting-row">
          <span>Notifications</span>
          <select value={preferences.notifications} disabled={saving}
            onChange={(event) => {
              const notifications = event.target.value as Preferences["notifications"];
              void update({ notifications });
            }}>
            <option value="issues-only">Issues Only</option>
            <option value="all">All Connection Changes</option>
            <option value="off">Off</option>
          </select>
        </label>
        {preferences.notifications !== "off" &&
          <button className="quiet notification-button" onClick={() => void invoke("enable_notifications")}>
            Request Notification Permission
          </button>}
        <label className="setting-row">
          <span>Launch at Login</span>
          <input type="checkbox" checked={preferences.launchAtLogin} disabled={saving}
            onChange={(event) => void update({ launchAtLogin: event.target.checked })} />
        </label>
      </section>
      {error && <p className="settings-error" role="alert">{error}</p>}
      <DirectorySources sources={preferences.directorySources} />
      <section className="privacy" aria-label="Privacy">
        <h2>VPN Gate Privacy</h2>
        <p>VPN Gate Connect is an unofficial client for volunteer relays. VPN Gate logs connections and directory requests.
          A relay can see traffic without end-to-end encryption. While connected, the app sends system DNS queries to Quad9 through the tunnel.</p>
        <button className="quiet" onClick={() => void invoke("open_privacy_policy")}>Read VPN Gate’s Logging Policy</button>
      </section>
    </main>
  );
}

function DirectorySources({ sources }: { sources: string[] }) {
  const [draft, setDraft] = useState(sources);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [savedMessage, setSavedMessage] = useState("");
  const saved = JSON.stringify(sources);
  useEffect(() => setDraft(JSON.parse(saved) as string[]), [saved]);
  const dirty = JSON.stringify(draft) !== saved;

  function change(next: string[]) {
    setDraft(next);
    setError("");
    setSavedMessage("");
  }

  function move(index: number, offset: number) {
    const next = [...draft];
    [next[index], next[index + offset]] = [next[index + offset], next[index]];
    change(next);
  }

  async function save(reset: boolean) {
    setSaving(true);
    setError("");
    setSavedMessage("");
    try {
      const result = await invoke<Preferences>("set_directory_sources", {
        sources: reset ? null : draft,
      });
      setDraft(result.directorySources);
      setSavedMessage("Saved. Sources will be used on the next directory refresh.");
    } catch (problem) {
      setError(String(problem));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="directory-sources" aria-labelledby="sources-heading">
      <h2 id="sources-heading">Relay Directory Sources</h2>
      <p id="source-help">Tried from top to bottom. The first valid catalog wins; errors and timeouts
        move to the next source. This order does not affect VPN relay selection.</p>
      <p>Use direct HTTP or HTTPS URLs for VPN Gate CSV lists. HTTP can be modified in transit;
        mirrors may be out of date. Maintain your source list manually.</p>
      <ol className="source-list" aria-describedby="source-help">
        {draft.map((url, index) => (
          <li key={index}>
            <label className="sr-only" htmlFor={`source-${index}`}>Directory source {index + 1}</label>
            <input id={`source-${index}`} type="url" value={url} placeholder="https://…/relays.csv"
              spellCheck={false} disabled={saving} onChange={(event) => {
                change(draft.map((value, i) => i === index ? event.target.value : value));
              }} />
            <div className="source-controls">
              <button type="button" aria-label={`Move source ${index + 1} up`}
                disabled={saving || index === 0} onClick={() => move(index, -1)}>↑</button>
              <button type="button" aria-label={`Move source ${index + 1} down`}
                disabled={saving || index === draft.length - 1} onClick={() => move(index, 1)}>↓</button>
              <button type="button" aria-label={`Remove source ${index + 1}`}
                disabled={saving} onClick={() => change(draft.filter((_, i) => i !== index))}>Remove</button>
            </div>
          </li>
        ))}
      </ol>
      <div className="actions">
        <button type="button" onClick={() => change([...draft, ""])} disabled={saving || draft.length >= 10}>Add Source</button>
        <button type="button" onClick={() => void save(true)} disabled={saving}>Restore Defaults</button>
        <button className="primary" type="button" onClick={() => void save(false)}
          disabled={saving || !dirty || !draft.some((url) => url.trim())}>Save Sources</button>
      </div>
      {dirty && <p>Unsaved changes</p>}
      {savedMessage && <p role="status">{savedMessage}</p>}
      {error && <p className="settings-error" role="alert">{error}</p>}
    </section>
  );
}
