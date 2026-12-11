import { open } from "@tauri-apps/plugin-dialog";
import { AnimatePresence, motion } from "motion/react";
import { memo, useState, type ReactNode } from "react";
import { api, type Depth, type Detection, type Progress, type Report, type Verdict } from "./api";
import type { Lang, Words } from "./i18n";
import { Add, Box, Danger, DocumentCode, FolderOpen, GlobalSearch, Minus, ProtectVirus, ShieldSearch, ShieldTick, TerminalError } from "./icons";
import { fileName, Mark, Path } from "./parts";
import type { Protection } from "./useProtection";

export type ScanState =
  | { step: "idle" }
  | { step: "scanning"; progress: Progress }
  | { step: "done"; report: Report };

type Props = {
  t: Words;
  lang: Lang;
  state: ScanState;
  protection: Protection;
  dropping: boolean;
  /** Paths already moved to quarantine. */
  moved: Set<string>;
  onScan: (path: string) => void;
  onMachineScan: (depth: Depth) => void;
  onStop: () => void;
  onReset: () => void;
  onQuarantine: (detections: Detection[]) => void;
};

const appear = { initial: { opacity: 0, scale: 0.98 }, animate: { opacity: 1, scale: 1 }, transition: { duration: 0.22 } };
const strong = (d: Detection) => d.level === "severe" || d.level === "likely";
// A suspicious command line names a program that may be innocent: never part of "move all".
const bulk = (d: Detection) => strong(d) && !d.protected && d.name !== "Suspicious.Command";

function Action({ icon, title, body, onClick, primary }: { icon: ReactNode; title: string; body: string; onClick: () => void; primary?: boolean }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`flex min-w-0 flex-col items-start gap-1.5 rounded-2xl p-3.5 text-left transition-colors active:scale-[0.98] ${primary ? "bg-sun text-night hover:bg-sun-deep" : "bg-surface hover:bg-line"}`}
    >
      {icon}
      <span className="font-bold">{title}</span>
      <span className={`text-xs leading-relaxed ${primary ? "text-night" : "text-muted"}`}>{body}</span>
    </button>
  );
}

function Home({ t, protection, dropping, onScan, onMachineScan }: Pick<Props, "t" | "protection" | "dropping" | "onScan" | "onMachineScan">) {
  const { on, busy, toggle } = protection;

  async function pick(directory: boolean) {
    const path = await open({ directory, multiple: false });
    if (path) onScan(path);
  }

  return (
    <motion.div {...appear} className="stagger flex min-h-0 grow flex-col gap-3 overflow-y-auto overscroll-contain">
      <div className="flex shrink-0 flex-wrap items-center gap-4 rounded-3xl bg-surface px-5 py-4">
        <ShieldTick size={44} className={`shrink-0 ${on ? "text-safe" : "text-muted"}`} />
        <div className="min-w-52 grow basis-0">
          <h2 className="display text-xl">{on ? t.protectedTitle : t.unprotectedTitle}</h2>
          <p className="mt-1 text-sm text-muted">{on ? t.protectedBody : t.unprotectedBody}</p>
        </div>
        {!on && (
          <button type="button" disabled={busy} onClick={() => void toggle()} className="btn shrink-0 bg-paper hover:bg-line">
            {t.turnOn}
          </button>
        )}
      </div>

      {/* Left open, so the field behind shows through. */}
      <div
        className={`flex min-h-36 grow flex-col items-center justify-center gap-2 rounded-3xl border-2 border-dashed p-3 text-center transition-colors ${dropping ? "border-sun bg-sun-soft" : "border-line"}`}
      >
        <motion.div
          animate={{ scale: dropping ? 1.2 : 1, y: [0, -7, 0] }}
          transition={{ y: { duration: 2.6, repeat: Infinity, ease: "easeInOut" } }}
        >
          <Mark size={56} />
        </motion.div>
        <h2 className="display text-2xl">{t.dropTitle}</h2>
        <p className="max-w-sm text-sm text-muted">{t.dropBody}</p>
      </div>

      <div className="stagger grid shrink-0 grid-cols-2 gap-3 min-[960px]:grid-cols-4">
        <Action primary icon={<ShieldSearch size={24} />} title={t.quick} body={t.quickBody} onClick={() => onMachineScan("quick")} />
        <Action icon={<ProtectVirus size={24} />} title={t.full} body={t.fullBody} onClick={() => onMachineScan("full")} />
        <Action icon={<FolderOpen size={24} />} title={t.folder} body={t.folderBody} onClick={() => void pick(true)} />
        <Action icon={<DocumentCode size={24} />} title={t.file} body={t.fileBody} onClick={() => void pick(false)} />
      </div>
    </motion.div>
  );
}

export const ScanView = memo(function ScanView(props: Props) {
  const { t, lang, state, moved, onStop, onReset, onQuarantine } = props;

  if (state.step === "scanning") {
    return (
      <motion.div {...appear} className="flex grow flex-col items-center justify-center gap-5 rounded-3xl bg-surface p-8 text-center">
        <motion.div animate={{ scale: [1, 1.15, 1], rotate: [0, -6, 6, 0] }} transition={{ duration: 1.4, repeat: Infinity }}>
          <ProtectVirus size={56} />
        </motion.div>
        <h2 className="display text-xl">{t.scanning}</h2>
        <p>
          <span className="display block text-6xl tabular-nums">{state.progress.scanned}</span>
          <span className="mt-2 block text-muted">{t.filesRead}</span>
        </p>
        <div className="h-1.5 w-80 max-w-full overflow-hidden rounded-full bg-line">
          <div className="sweep h-full w-1/3 rounded-full bg-sun" />
        </div>
        <div className="flex h-5 w-full max-w-xl justify-center font-mono text-xs text-muted">
          <Path value={state.progress.current} />
        </div>
        <button type="button" onClick={onStop} className="btn bg-paper hover:bg-line">
          {t.stop}
        </button>
      </motion.div>
    );
  }

  if (state.step === "done") {
    const { report } = state;
    const found = report.detections.length;
    const title = found
      ? (found === 1 ? t.threat : t.threats).replace("{n}", String(found))
      : report.stopped
        ? t.stopped
        : t.clean;
    const movable = report.detections.filter((d) => bulk(d) && !moved.has(d.path));
    return (
      <motion.div {...appear} className="flex min-h-0 grow flex-col gap-3">
        <div className={`flex flex-wrap items-center gap-4 rounded-3xl p-5 ${found ? "bg-danger-soft" : "bg-surface"}`}>
          {found ? <Danger size={44} className="shrink-0 text-danger" /> : <ShieldTick size={44} className="shrink-0 text-safe" />}
          <div className="min-w-52 grow basis-0">
            <h2 className="display text-2xl">{title}</h2>
            <p className="mt-1 text-sm text-muted tabular-nums">
              {t.summary.replace("{n}", String(report.scanned)).replace("{s}", Math.max(report.elapsedMs / 1000, 0.1).toFixed(1))}
            </p>
          </div>
          {movable.length > 1 && (
            <button type="button" onClick={() => onQuarantine(movable)} className="btn shrink-0 bg-danger text-night">
              <Box size={18} />
              {t.moveAll.replace("{n}", String(movable.length))}
            </button>
          )}
          <button type="button" onClick={onReset} className="btn shrink-0 bg-sun text-night hover:bg-sun-deep">
            {t.again}
          </button>
        </div>
        {!found && !report.stopped && <p className="rounded-2xl bg-surface px-4 py-3 text-sm text-muted">{t.cleanNote}</p>}
        <ul className="min-h-0 grow space-y-2 overflow-y-auto overscroll-contain">
          {report.detections.map((d) => (
            <Row key={d.path} t={t} lang={lang} detection={d} moved={moved.has(d.path)} onQuarantine={onQuarantine} />
          ))}
        </ul>
      </motion.div>
    );
  }

  return <Home {...props} />;
});

type RowProps = { t: Words; lang: Lang; detection: Detection; moved: boolean; onQuarantine: (d: Detection[]) => void };

type Vt = { step: "idle" } | { step: "loading" } | { step: "done"; verdict: Verdict | null } | { step: "error"; message: string };

// Memoized: moving one file to quarantine must not redraw every other result.
const Row = memo(function Row({ t, lang, detection, moved, onQuarantine }: RowProps) {
  const [open, setOpen] = useState(false);
  const [vt, setVt] = useState<Vt>({ step: "idle" });
  const Icon = /\.(bat|cmd|ps1|vbs|vbe|wsf|js|hta|py|sh)$/i.test(detection.path) ? TerminalError : DocumentCode;
  const bad = strong(detection);

  async function checkVirusTotal() {
    setVt({ step: "loading" });
    try {
      setVt({ step: "done", verdict: await api.virustotal(detection.path) });
    } catch (e) {
      setVt({ step: "error", message: String(e) });
    }
  }

  const verdict = vt.step === "done" ? vt.verdict : null;
  const flagged = verdict ? verdict.malicious + verdict.suspicious : 0;
  return (
    <li className={`rounded-2xl border-l-4 bg-surface p-4 ${detection.level === "severe" ? "border-danger" : "border-sun"}`}>
      <div className="flex flex-wrap items-center gap-3">
        <Icon size={30} className={`shrink-0 ${bad ? "text-danger" : "text-ink"}`} />
        <div className="min-w-48 grow basis-0">
          <p className="truncate font-bold select-text">{fileName(detection.path)}</p>
          <Path value={detection.path} className="text-sm text-muted" />
          <p className="mt-1 truncate text-sm">
            <span className={`font-semibold ${bad ? "text-danger" : "text-ink"}`}>{t.levels[detection.level]}</span>
            <span className="ml-3 text-muted select-text">{detection.name}</span>
          </p>
        </div>
        <div className="ml-auto flex shrink-0 items-center gap-2">
          <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="btn bg-paper hover:bg-line">
            {open ? <Minus size={16} /> : <Add size={16} />}
            {t.why}
          </button>
          {moved ? (
            <span className="flex items-center gap-2 px-2 font-semibold text-safe">
              <ShieldTick size={20} />
              {t.moved}
            </span>
          ) : detection.protected ? (
            <span className="max-w-40 text-xs text-muted">{detection.name.startsWith("Memory.") ? t.inMemory : t.systemFile}</span>
          ) : (
            <button type="button" onClick={() => onQuarantine([detection])} className="btn bg-sun text-night hover:bg-sun-deep">
              <Box size={18} />
              {t.move}
            </button>
          )}
        </div>
      </div>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} className="overflow-hidden">
            <ul>
              {detection.reasons.map((r) => (
                <li key={r.fr} className="flex gap-3 pt-3 pl-10 text-sm">
                  <span className="w-8 shrink-0 font-bold tabular-nums">{r.points ? `+${r.points}` : ""}</span>
                  <span className="select-text">{r[lang]}</span>
                </li>
              ))}
            </ul>
            <div className="flex flex-wrap items-center gap-2 pt-3 pl-10 text-xs">
              <span className="text-muted">{t.foundBy}</span>
              {detection.engines.map((e) => (
                <span key={e} className="rounded-md bg-line px-2 py-1 font-semibold">
                  {t.engines[e]}
                </span>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-3 pt-3 pl-10 text-sm">
              <button type="button" onClick={() => void checkVirusTotal()} disabled={vt.step === "loading"} className="btn bg-paper hover:bg-line">
                <GlobalSearch size={16} />
                {t.vt}
              </button>
              {vt.step === "error" && <span className="text-danger select-text">{vt.message}</span>}
              {vt.step === "done" &&
                (verdict ? (
                  <span className={flagged ? "font-semibold text-danger" : "font-semibold text-safe"}>
                    {flagged ? t.vtEngines.replace("{n}", String(flagged)) : t.vtClean}
                    <span className="ml-2 font-normal text-muted tabular-nums">
                      {flagged}/{flagged + verdict.undetected}
                    </span>
                    {verdict.names[0] && <span className="ml-2 font-normal text-muted select-text">{verdict.names[0]}</span>}
                  </span>
                ) : (
                  <span className="text-muted">{t.vtUnknown}</span>
                ))}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </li>
  );
});
