export type DependencyState = "up" | "down";

export interface Dependency {
  name: string;
  status: DependencyState;
  error?: string;
}

export interface ServiceStatus {
  status: "operational" | "degraded";
  service: string;
  checked_at: string;
  dependencies: Dependency[];
}

interface Envelope<T> {
  data?: T;
  error?: { code: string; message: string };
}

export async function fetchStatus(signal?: AbortSignal): Promise<ServiceStatus> {
  const res = await fetch("/api/v1/status", signal ? { signal } : {});
  const body = (await res.json().catch(() => ({}))) as Envelope<ServiceStatus>;
  if (!res.ok || !body.data) {
    throw new Error(body.error?.message ?? `Request failed (${res.status})`);
  }
  return body.data;
}
