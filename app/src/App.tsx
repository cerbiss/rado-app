import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { motion, MotionConfig, useAnimate } from "motion/react";
import { lazy, memo, startTransition, Suspense, useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { api, onEvent, type Depth, type Detection, type Progress, type QuarantineEntry, type Report } from "./api";
import { AsciiField } from "./AsciiField";
import { ExclusionsView } from "./ExclusionsView";
import { words, type Lang, type Words } from "./i18n";
import { Box, Cpu, DocumentCode, EyeSlash, Globe, Rotate, ShieldSearch, ShieldTick } from "./icons";
import { PinPrompt } from "./PinPrompt";
import { ProtectionView } from "./ProtectionView";
import { QuarantineView } from "./QuarantineView";
import { ScanView, type ScanState } from "./ScanView";
import { EMPTY_DRAFT, ScriptView, type Draft } from "./ScriptView";
import { TitleBar } from "./TitleBar";
import { useProtection } from "./useProtection";

// The screens opened least are fetched when first asked for.
const KernelView = lazy(() => import("./KernelView"));
const HistoryView = lazy(() => import("./HistoryView"));
const SettingsView = lazy(() => import("./SettingsView"));

function savedLang(): Lang {
  const saved = localStorage.getItem("rado-lang");
  if (saved === "en" || saved === "fr") return saved;
  return navigator.language.startsWith("fr") ? "fr" : "en";
}

type Tab = "scan" | "script" | "protection" | "quarantine" | "kernel" | "history" | "exclusions" | "settings";

/** Settings, drawn as sliders. */
const Sliders = ({ size = 18 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
    <path d="M4 7h10M18 7h2M4 17h2M10 17h10" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    <circle cx="16" cy="7" r="2" stroke="currentColor" strokeWidth="1.5" />
    <circle cx="8" cy="17" r="2" stroke="currentColor" strokeWidth="1.5" />
  </svg>
);

/** The name of a screen, as the sidebar and the heading show it. */
function label(t: Words, tab: Tab, quarantined: number) {
  if (tab === "script") return t.checkNav;
  if (tab === "quarantine" && quarantined) return `${t.quarantine} (${quarantined})`;
  return t[tab];
}

// The everyday screens first, the technical ones after a line.
const GROUPS: [Tab, ReactNode][][] = [
  [
    ["scan", <ShieldSearch size={18} />],
    ["script", <DocumentCode size={18} />],
    ["protection", <ShieldTick size={18} />],
    ["quarantine", <Box size={18} />],
  ],
  [
    ["kernel", <Cpu size={18} />],
    ["history", <Rotate size={18} />],
    ["exclusions", <EyeSlash size={18} />],
    ["settings", <Sliders size={18} />],
  ],
];

type SidebarProps = {
  t: Words;
  tab: Tab;
  quarantined: number;
  on: boolean;
  busy: boolean;
  onToggle: () => Promise<void>;
  onSelect: (tab: Tab) => void;
};

// Memoized: scan progress arrives every frame, and the sliding highlight and switch would
// otherwise be measured again each time.
const Sidebar = memo(function Sidebar({ t, tab, quarantined, on, busy, onToggle, onSelect }: SidebarProps) {
  return (
    <aside className="flex w-52 shrink-0 flex-col gap-1 overflow-y-auto border-r border-line bg-paper p-3">
      <nav aria-label="Sections" className="flex flex-col">
        {GROUPS.map((group, i) => (
          <div key={i} className={`flex flex-col gap-1 ${i ? "mt-2 border-t border-line pt-2" : ""}`}>
            {group.map(([id, icon]) => (
              <button
                key={id}
                type="button"
                aria-current={tab === id}
                onClick={() => onSelect(id)}
                className={`relative isolate flex min-h-10 shrink-0 items-center gap-2.5 rounded-xl px-3 text-left text-sm ${tab === id ? "font-bold text-night" : "hover:bg-surface"}`}
              >
                {tab === id && (
                  <motion.span layoutId="nav" transition={{ type: "spring", stiffness: 480, damping: 34 }} className="absolute inset-0 -z-10 rounded-xl bg-sun" />
                )}
                <span className="shrink-0">{icon}</span>
                <span className="truncate">{label(t, id, quarantined)}</span>
              </button>
            ))}
          </div>
        ))}
      </nav>
      <div className="mt-auto space-y-2 pt-3">
        <button
          type="button"
          aria-pressed={on}
          disabled={busy}
          onClick={() => void onToggle()}
          className="flex w-full items-center gap-3 rounded-2xl bg-surface p-3 text-left hover:bg-line"
        >
          <span className="min-w-0 grow text-xs">
            <span className="block text-muted">{t.protectionTitle}</span>
            <span className={`block text-sm font-bold ${on ? "text-safe" : ""}`}>{on ? t.protectionOn : t.protectionOff}</span>
          </span>
          {/* The switch itself */}
          <span aria-hidden="true" className={`flex h-5 w-9 shrink-0 items-center rounded-full p-0.5 ${on ? "justify-end bg-safe" : "justify-start bg-line"}`}>
            <motion.span layout transition={{ type: "spring", stiffness: 600, damping: 30 }} className="size-4 rounded-full bg-ink" />
          </span>
        </button>
      </div>
    </aside>
  );
});

export function App() {
  const [lang, setLang] = useState<Lang>(savedLang);
  const [tab, setTab] = useState<Tab>("scan");
  const [state, setState] = useState<ScanState>({ step: "idle" });
  const [signatures, setSignatures] = useState<number | null>(null);
  const [items, setItems] = useState<QuarantineEntry[]>([]);
  const [moved, setMoved] = useState<Set<string>>(new Set());
  const [error, setError] = useState("");
  const [dropping, setDropping] = useState(false);
  const [moving, setMoving] = useState(true);
  // Kept here so that switching screens does not throw away what was pasted.
  const [draft, setDraft] = useState<Draft>(EMPTY_DRAFT);
  const [banner, animate] = useAnimate<HTMLParagraphElement>();
  const busy = useRef(false);
  const t = words[lang];

  const fail = useCallback(
    (e: unknown) => {
      setError(String(e));
      if (banner.current) animate(banner.current, { x: [0, -9, 8, -5, 3, 0] }, { duration: 0.35 });
    },
    [animate, banner],
  );

  const refresh = useCallback(() => api.list().then(setItems).catch(fail), [fail]);
  const protection = useProtection(refresh, fail);

  const run = useCallback(
    async (what: string, job: (progress: (p: Progress) => void) => Promise<Report>) => {
      if (busy.current) return;
      busy.current = true;
      setError("");
      setTab("scan");
      setMoved(new Set());
      setState({ step: "scanning", progress: { scanned: 0, current: what } });
      try {
        const report = await job((progress) => setState((s) => (s.step === "scanning" ? { step: "scanning", progress } : s)));
        setState({ step: "done", report });
      } catch (e) {
        setState({ step: "idle" });
        fail(e);
      } finally {
        busy.current = false;
      }
    },
    [fail],
  );
  const scan = useCallback((path: string) => run(path, (progress) => api.scan({ kind: "path", path }, progress)), [run]);
  const machineScan = useCallback((depth: Depth) => run("", (progress) => api.scan({ kind: depth }, progress)), [run]);

  /** The look is stored with the rest of the configuration, and may change under us. */
  const readSettings = useCallback(async () => {
    const config = await api.config();
    setMoving(config.general.moving_background);
    if (config.general.language !== "auto") setLang(config.general.language);
  }, []);

  // Start-up: read the engine's status, and scan the path the app was opened with.
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    api.status().then((s) => setSignatures(s.signatures)).catch(fail);
    api.openedWith().then((path) => path && void scan(path)).catch(fail);
    readSettings().catch(fail);
    void refresh();
  }, [scan, fail, refresh, readSettings]);

  useEffect(() => {
    // A second launch with a file or folder hands it to this window.
    const opened = listen<string>("open-path", (e) => void scan(e.payload));
    const quick = listen("tray-quick-scan", () => void machineScan("quick"));
    const events = onEvent((e) => {
      if (e.event === "config_changed") readSettings().catch(fail);
    });
    const drops = getCurrentWebview().onDragDropEvent((e) => {
      if (e.payload.type === "drop") {
        setDropping(false);
        if (e.payload.paths[0]) void scan(e.payload.paths[0]);
      } else {
        setDropping(e.payload.type !== "leave");
      }
    });
    return () => {
      for (const listener of [opened, quick, events, drops]) void listener.then((off) => off());
    };
  }, [scan, machineScan, readSettings, fail]);

  useEffect(() => {
    document.documentElement.lang = lang;
    localStorage.setItem("rado-lang", lang);
  }, [lang]);

  /** The user's own choice of language, stored for next time. */
  const chooseLang = useCallback(
    (next: Lang) => {
      setLang(next);
      api.changeConfig((c) => void (c.general.language = next)).catch(fail);
    },
    [fail],
  );

  /** Runs a quarantine action, then reloads the list. */
  const act = useCallback(
    async (action: () => Promise<unknown>) => {
      setError("");
      try {
        await action();
      } catch (e) {
        fail(e);
      }
      await refresh();
    },
    [fail, refresh],
  );

  const quarantine = useCallback(
    (detections: Detection[]) =>
      void act(async () => {
        // One at a time: each is checked and moved on its own.
        for (const d of detections) {
          await api.quarantine(d.path, d.name);
          setMoved((m) => new Set(m).add(d.path));
        }
      }),
    [act],
  );

  const restore = useCallback(
    (item: QuarantineEntry) =>
      void act(async () => {
        await api.restore(item.id);
        setMoved((m) => {
          const next = new Set(m);
          next.delete(item.origin);
          return next;
        });
      }),
    [act],
  );

  const remove = useCallback((id: string) => void act(() => api.remove(id)), [act]);
  const stop = useCallback(() => void api.stop(), []);
  const reset = useCallback(() => setState({ step: "idle" }), []);

  const select = useCallback((next: Tab) => {
    // A message belongs to the screen it happened on.
    setError("");
    // The screen in view stays until the next one is ready, so a lazy one never flashes blank.
    startTransition(() => setTab(next));
  }, []);

  const title = label(t, tab, items.length);

  return (
    <MotionConfig reducedMotion="never">
    <div className="flex h-screen flex-col">
      <AsciiField moving={moving} />
      <PinPrompt t={t} />
      <TitleBar />
      <div className="flex min-h-0 grow">
        <Sidebar t={t} tab={tab} quarantined={items.length} on={protection.on} busy={protection.busy} onToggle={protection.toggle} onSelect={select} />

        <div className="flex min-w-0 grow flex-col gap-3 p-4">
          <header className="flex items-center justify-between gap-4">
            <h1 key={title} className="display text-2xl">{title}</h1>
            <button type="button" aria-label={t.otherLabel} onClick={() => chooseLang(lang === "en" ? "fr" : "en")} className="btn bg-surface hover:bg-line">
              <Globe size={18} />
              {t.other}
            </button>
          </header>

          <p ref={banner} role="alert" className={error ? "rounded-xl bg-danger-soft px-4 py-3 font-semibold text-danger" : "hidden"}>
            {error}
          </p>

          <main className="flex min-h-0 grow flex-col">
            <Suspense fallback={null}>
            <motion.div
              key={tab}
              initial={{ opacity: 0, x: 40 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ type: "spring", stiffness: 300, damping: 30 }}
              className="flex min-h-0 grow flex-col"
            >
            {tab === "scan" && (
              <ScanView
                t={t}
                lang={lang}
                state={state}
                protection={protection}
                dropping={dropping}
                moved={moved}
                onScan={scan}
                onMachineScan={machineScan}
                onStop={stop}
                onReset={reset}
                onQuarantine={quarantine}
              />
            )}
            {tab === "script" && <ScriptView t={t} lang={lang} draft={draft} setDraft={setDraft} />}
            {tab === "protection" && <ProtectionView t={t} lang={lang} protection={protection} />}
            {tab === "quarantine" && (
              <QuarantineView t={t} lang={lang} items={items} onRestore={restore} onDelete={remove} />
            )}
            {tab === "kernel" && <KernelView t={t} lang={lang} />}
            {tab === "history" && <HistoryView t={t} lang={lang} />}
            {tab === "exclusions" && <ExclusionsView t={t} />}
            {tab === "settings" && <SettingsView t={t} lang={lang} setLang={chooseLang} />}
            </motion.div>
            </Suspense>
          </main>

          <footer className="flex flex-wrap justify-between gap-2 px-1 text-xs text-muted">
            <span>{signatures !== null && (signatures === 1 ? t.footer : t.footerMany).replace("{n}", String(signatures))}</span>
            <span>{t.early}</span>
          </footer>
        </div>
      </div>
    </div>
    </MotionConfig>
  );
}
