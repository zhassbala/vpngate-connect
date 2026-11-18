export type ServerRow = {
  id: string;
  countryCode: string;
  countryName: string;
  hostname: string;
  pingMs: number | null;
};

export type ListResponse = {
  rows: ServerRow[];
  lastHostId: string | null;
  fetchedAt: number | null;
  error: string | null;
  refreshing: boolean;
};

export type Phase = "disconnected" | "connecting" | "connected" | "reconnecting" |
  "disconnecting" | "failed" | "unavailable" | "preview";

export type Session = {
  revision: number;
  operationId: string;
  phase: Phase;
  relay: { id: string; hostname: string; country: string; protocol: string } | null;
  connectedAt: number | null;
  issue: { code: string; detail: string } | null;
};

export type Preferences = {
  appearance: "system" | "light" | "dark";
  notifications: "issues-only" | "all" | "off";
  launchAtLogin: boolean;
  directorySources: string[];
};
