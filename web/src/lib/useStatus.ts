import { useCallback, useEffect, useState } from "react";
import { fetchStatus, type ServiceStatus } from "./api";

export type StatusState =
  | { phase: "loading" }
  | { phase: "error"; message: string }
  | { phase: "ready"; status: ServiceStatus };

const POLL_MS = 15_000;

export function useStatus(): { state: StatusState; refresh: () => void } {
  const [state, setState] = useState<StatusState>({ phase: "loading" });
  const [tick, setTick] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    fetchStatus(controller.signal)
      .then((status) => setState({ phase: "ready", status }))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setState({ phase: "error", message: err instanceof Error ? err.message : "Unknown error" });
      });
    return () => controller.abort();
  }, [tick]);

  useEffect(() => {
    const id = setInterval(() => setTick((t) => t + 1), POLL_MS);
    return () => clearInterval(id);
  }, []);

  const refresh = useCallback(() => setTick((t) => t + 1), []);
  return { state, refresh };
}
