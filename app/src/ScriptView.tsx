import { memo, useState } from "react";
import { api, type Detection } from "./api";
import type { Lang, Words } from "./i18n";
import { Danger, DocumentCode, GlobalSearch } from "./icons";

const KINDS = [
  ["bat", "Batch"],
  ["ps1", "PowerShell"],
  ["vbs", "VBScript"],
  ["js", "JavaScript"],
  ["html", "HTML"],
  ["py", "Python"],
  ["sh", "Shell"],
  ["reg", "Registry"],
] as const;

export type Draft = { text: string; kind: string; result: { found: Detection | null } | null };
export const EMPTY_DRAFT: Draft = { text: "", kind: "bat", result: null };

type Props = { t: Words; lang: Lang; draft: Draft; setDraft: (next: Draft | ((now: Draft) => Draft)) => void };

/** Paste a script and have the whole engine judge it, without saving or running it. */
export const ScriptView = memo(function ScriptView({ t, lang, draft, setDraft }: Props) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const { text, kind, result } = draft;
  const found = result?.found;

  async function check() {
    if (!text.trim() || busy) return;
    setBusy(true);
    setError("");
    try {
      const answer = await api.checkText(text, kind);
      // The text may have been edited while it was being read: then this answer is stale.
      setDraft((now) => (now.text === text && now.kind === kind ? { ...now, result: { found: answer } } : now));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stagger flex min-h-0 grow flex-col gap-3 overflow-y-auto overscroll-contain">
      <p className="rounded-2xl bg-surface px-4 py-3 text-sm text-muted">{t.scriptBody}</p>

      <div role="group" aria-label={t.scriptKind} className="flex flex-wrap gap-1.5">
        {KINDS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            aria-pressed={kind === id}
            onClick={() => setDraft({ text, kind: id, result: null })}
            className={`rounded-lg px-3 py-1.5 text-sm font-semibold ${kind === id ? "bg-sun text-night" : "bg-surface hover:bg-line"}`}
          >
            {label}
          </button>
        ))}
      </div>

      <textarea
        value={text}
        aria-label={t.scriptInput}
        placeholder={t.scriptInput}
        spellCheck={false}
        autoComplete="off"
        wrap="off"
        onChange={(e) => setDraft({ text: e.target.value, kind, result: null })}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) void check();
        }}
        className="min-h-44 grow resize-none rounded-2xl border border-line bg-surface p-4 font-mono text-[13px] leading-6 select-text placeholder:text-muted"
      />

      <div className="flex flex-wrap items-center gap-3">
        <button type="button" disabled={!text.trim() || busy} onClick={() => void check()} className="btn bg-sun text-night hover:bg-sun-deep">
          <GlobalSearch size={18} />
          {busy ? t.checking : t.checkScript}
        </button>
        <button type="button" disabled={!text} onClick={() => setDraft({ text: "", kind, result: null })} className="btn bg-surface hover:bg-line">
          {t.clear}
        </button>
        <span className="text-xs text-muted">Ctrl + Enter</span>
      </div>

      {error && <p className="rounded-xl bg-danger-soft px-4 py-3 font-semibold text-danger">{error}</p>}

      <div aria-live="polite">
        {found && (
          <div className="rounded-2xl bg-danger-soft p-5">
            <div className="flex items-center gap-4">
              <Danger size={36} className="shrink-0 text-danger" />
              <div className="min-w-0">
                <h2 className="display text-xl text-danger">{t.levels[found.level]}</h2>
                <p className="truncate text-sm text-muted select-text">{found.name}</p>
              </div>
            </div>
            <ul className="mt-3 space-y-1.5 text-sm">
              {found.reasons.map((r) => (
                <li key={r.fr} className="select-text">
                  {r[lang]}
                </li>
              ))}
            </ul>
          </div>
        )}
        {result && !found && (
          <div className="flex items-center gap-4 rounded-2xl bg-surface p-5">
            <DocumentCode size={32} className="shrink-0 text-muted" />
            <p>{t.scriptNothing}</p>
          </div>
        )}
      </div>
    </div>
  );
});
