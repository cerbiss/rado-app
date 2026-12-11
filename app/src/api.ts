/** The app's side of the engine contract. The types in ./ipc are generated from Rust. */
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { Config } from "./ipc/Config";
import type { ErrorCode } from "./ipc/ErrorCode";
import type { Event } from "./ipc/Event";
import type { IpcError } from "./ipc/IpcError";
import type { Reply } from "./ipc/Reply";
import type { Report } from "./ipc/Report";
import type { Request } from "./ipc/Request";
import type { ScanProgress } from "./ipc/ScanProgress";
import type { ScanTarget } from "./ipc/ScanTarget";

export type { Config, Event, Report };
export type { Detection } from "./ipc/Detection";
export type { DefinitionsStatus } from "./ipc/DefinitionsStatus";
export type { FeedStatus } from "./ipc/FeedStatus";
export type { Engine } from "./ipc/Engine";
export type { HistoryEntry } from "./ipc/HistoryEntry";
export type { Level } from "./ipc/Level";
export type { Protection } from "./ipc/Protection";
export type { QuarantineEntry } from "./ipc/QuarantineEntry";
export type { Status } from "./ipc/Status";
export type Progress = Pick<ScanProgress, "scanned" | "current">;
export type Depth = "quick" | "full";

export type Verdict = { malicious: number; suspicious: number; undetected: number; reputation: number; names: string[] };
export type Integrity = {
  secure_boot: boolean | null;
  test_signing: boolean | null;
  vulnerable_driver_blocklist: boolean | null;
  device_guard: boolean | null;
  hvci: boolean | null;
};
export type DriverFinding = {
  name: string;
  state: number | null;
  start: number | null;
  path: string | null;
  signed: boolean | null;
  byovd: boolean;
  unregistered: boolean;
  masquerade: boolean;
  dangerous_imports: string[];
  risk: number;
  reasons: { points: number; fr: string; en: string }[];
};
export type KernelAudit = { elevated: boolean; drivers: DriverFinding[]; integrity: Integrity; errors: string[] };

let askPin: () => Promise<string | null> = () => Promise.resolve(null);
/** The window says how to ask for the tamper PIN. */
export function onPinNeeded(ask: () => Promise<string | null>) {
  askPin = ask;
}

/** A request the engine turned down. Reads as its message; the code says why. */
export class Refused {
  constructor(
    readonly code: ErrorCode | undefined,
    readonly message: string,
  ) {}
  toString() {
    return this.message;
  }
}

type Data<T extends Reply["type"]> = Extract<Reply, { type: T }> extends { data: infer D } ? D : undefined;

/**
 * One request. `expect` names the reply wanted; a change that went through the administrator
 * prompt only answers "done", so reload afterwards rather than relying on the data.
 */
async function rpc<T extends Reply["type"]>(request: Request, expect: T, pin?: string): Promise<Data<T>> {
  try {
    const reply = await invoke<Reply>("rpc", { request, pin });
    return (reply.type === expect && "data" in reply ? reply.data : undefined) as Data<T>;
  } catch (e) {
    const failure = e as Partial<IpcError>;
    if (failure.code === "needs_pin" && !pin) {
      const typed = await askPin();
      if (typed) return rpc(request, expect, typed);
    }
    throw new Refused(failure.code, failure.message ?? String(e));
  }
}

export const onEvent = (handler: (event: Event) => void) => listen<Event>("rado-event", (e) => handler(e.payload));

/** Starts a scan and waits for its report. */
async function scan(target: ScanTarget, onProgress: (progress: Progress) => void): Promise<Report> {
  let id: number | undefined;
  // Events can arrive before the reply that says which scan is ours.
  const early: Event[] = [];
  let finish: (report: Report) => void;
  let fail: (message: string) => void;
  const finished = new Promise<Report>((resolve, reject) => {
    finish = resolve;
    fail = reject;
  });
  const handle = (e: Event) => {
    if (id === undefined) early.push(e);
    else if (e.event === "scan_progress" && e.data.scanId === id) push(e.data);
    else if (e.event === "scan_finished" && e.data.scan_id === id) finish(e.data.report);
    else if (e.event === "scan_failed" && e.data.scan_id === id) fail(e.data.message);
  };
  // Progress can arrive far faster than the screen can draw: keep the newest one and
  // hand it to React once per frame, never a queue of stale ones.
  let latest: Progress | null = null;
  let queued = false;
  let live = true;
  const flush = () => {
    queued = false;
    if (live && latest) {
      onProgress(latest);
      latest = null;
    }
  };
  const push = (progress: Progress) => {
    latest = progress;
    if (!queued) {
      queued = true;
      requestAnimationFrame(flush);
    }
  };
  const off = await onEvent(handle);
  try {
    id = (await rpc({ method: "scan_start", params: { target } }, "scan_started")).scan_id;
    early.splice(0).forEach(handle);
    return await finished;
  } finally {
    live = false;
    off();
  }
}

const done = (request: Request) => rpc(request, "done");
const config = () => rpc({ method: "config_get" }, "config");
const setConfig = (next: Config) => rpc({ method: "config_set", params: { config: next } }, "config");

export const api = {
  status: () => rpc({ method: "status" }, "status"),
  config,
  /** Reads the configuration afresh, changes it, saves it. */
  async changeConfig(change: (next: Config) => void): Promise<void> {
    const next = await config();
    change(next);
    await setConfig(next);
  },

  openedWith: () => invoke<string | null>("opened_with"),
  scan,
  stop: () => done({ method: "scan_cancel" }),
  checkText: (source: string, kind: string) => rpc({ method: "check_text", params: { source, kind } }, "detection"),

  list: () => rpc({ method: "quarantine_list" }, "quarantine"),
  quarantine: (path: string, threat: string) => rpc({ method: "quarantine_add", params: { path, threat } }, "quarantined"),
  /** Restoring also trusts the file, or protection would take it straight back. */
  restore: (id: string) => done({ method: "quarantine_restore", params: { id, exclude: true } }),
  remove: (id: string) => done({ method: "quarantine_delete", params: { id } }),

  history: () => rpc({ method: "history", params: { query: { search: null, kind: null, before: null, limit: 0 } } }, "history"),
  historyClear: () => done({ method: "history_clear" }),

  protectionEnable: () => done({ method: "protection_enable" }),
  protectionDisable: () => done({ method: "protection_disable" }),
  protectionPause: (minutes: number | null) => done({ method: "protection_pause", params: { minutes } }),
  protectionResume: () => done({ method: "protection_resume" }),

  definitionsStatus: () => rpc({ method: "definitions_status" }, "definitions"),
  definitionsUpdate: () => rpc({ method: "definitions_update" }, "definitions"),
  /** Saves the abuse.ch Auth-Key, or removes it with `null`. */
  feedKeySet: (key: string | null) => done({ method: "feed_key_set", params: { key } }),
  setTamperPin: (pin: string | null) => done({ method: "tamper_pin_set", params: { pin } }),

  virustotal: (path: string) => invoke<Verdict | null>("virustotal_check", { path }),
  kernelAudit: () => invoke<KernelAudit>("kernel_audit"),
  startupGet: () => invoke<boolean>("startup_get"),
  startupSet: (on: boolean) => invoke<void>("startup_set", { on }),
};
