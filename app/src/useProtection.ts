import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, onEvent, type Detection, type Protection as State } from "./api";

/** One thing real-time protection caught since the app opened. */
export type Caught = {
  id: number;
  outcome: "blocked" | "reported" | "quarantined";
  name: string;
  path: string;
  command?: string;
  reason?: { fr: string; en: string };
};

/**
 * The real-time switch and what it caught. It lives above the screens, so that nothing
 * is lost when the user is looking elsewhere.
 */
export function useProtection(onQuarantined: () => void, onError: (e: unknown) => void) {
  const [state, setState] = useState<State | null>(null);
  const [busy, setBusy] = useState(false);
  const [caught, setCaught] = useState<Caught[]>([]);
  const next = useRef(0);

  const refresh = useCallback(() => api.status().then((s) => setState(s.protection)).catch(onError), [onError]);

  useEffect(() => {
    void refresh();
    const add = (detection: Detection, outcome: Caught["outcome"], command?: string) =>
      setCaught((all) =>
        [{ id: next.current++, outcome, name: detection.name, path: detection.path, command, reason: detection.reasons[0] }, ...all].slice(0, 100),
      );
    const events = onEvent((e) => {
      if (e.event === "protection") setState(e.data);
      else if (e.event === "launch") add(e.data.detection, e.data.blocked ? "blocked" : "reported", e.data.command);
      else if (e.event === "detection") {
        add(e.data.detection, e.data.quarantined ? "quarantined" : "reported");
        if (e.data.quarantined) onQuarantined();
      }
    });
    return () => void events.then((off) => off());
  }, [refresh, onQuarantined]);

  const act = useCallback(
    async (action: () => Promise<unknown>) => {
      setBusy(true);
      try {
        await action();
      } catch (e) {
        onError(e);
      } finally {
        await refresh();
        setBusy(false);
      }
    },
    [onError, refresh],
  );

  const on = state?.enabled ?? false;
  const paused = on && !!state && (state.pausedUntil !== null || state.pausedUntilRestart);

  const toggle = useCallback(() => act(on ? api.protectionDisable : api.protectionEnable), [act, on]);
  const pause = useCallback((minutes: number | null) => act(() => api.protectionPause(minutes)), [act]);
  const resume = useCallback(() => act(api.protectionResume), [act]);
  const pausedUntil = state?.pausedUntil ?? null;

  // The same object until something in it changes, so the screens that show it can skip renders.
  return useMemo(
    () => ({ on, paused, pausedUntil, busy, caught, toggle, pause, resume }),
    [on, paused, pausedUntil, busy, caught, toggle, pause, resume],
  );
}

export type Protection = ReturnType<typeof useProtection>;
