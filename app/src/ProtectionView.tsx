import { memo } from "react";
import type { Lang, Words } from "./i18n";
import { ShieldTick } from "./icons";
import { Path } from "./parts";
import type { Protection } from "./useProtection";

type Props = { t: Words; lang: Lang; protection: Protection };

const TONE = { blocked: "bg-danger-soft text-danger", quarantined: "bg-sun-soft text-sun", reported: "bg-line text-ink" };

/** Real-time protection: the switch, what it watches, and what it caught. */
export const ProtectionView = memo(function ProtectionView({ t, lang, protection }: Props) {
  const { on, paused, pausedUntil, busy, toggle, pause, resume, caught } = protection;
  const time = new Intl.DateTimeFormat(lang, { timeStyle: "short" });
  const outcome = { blocked: t.blocked, quarantined: t.moved, reported: t.reported };

  return (
    <div className="stagger flex min-h-0 grow flex-col gap-3">
      <div className="flex flex-wrap items-center gap-5 rounded-3xl bg-surface p-6">
        <ShieldTick size={48} className={`shrink-0 ${on ? "text-safe" : "text-muted"}`} />
        <div className="min-w-60 grow basis-0">
          <h2 className="display text-2xl">{on ? t.protectedTitle : t.unprotectedTitle}</h2>
          <p className="mt-1 text-muted">{t.protectionBody}</p>
        </div>
        <button type="button" disabled={busy} onClick={() => void toggle()} className={`btn shrink-0 ${on ? "bg-paper hover:bg-line" : "bg-sun text-night hover:bg-sun-deep"}`}>
          {on ? t.turnOff : t.turnOn}
        </button>
      </div>

      {on && (
        <div className="flex flex-wrap items-center gap-2 rounded-2xl bg-surface p-3">
          {paused ? (
            <>
              <p className="grow px-2 font-semibold text-sun">
                {pausedUntil ? t.pausedUntil.replace("{time}", time.format(pausedUntil * 1000)) : t.pausedRestart}
              </p>
              <button type="button" disabled={busy} onClick={() => void resume()} className="btn bg-sun text-night hover:bg-sun-deep">
                {t.resume}
              </button>
            </>
          ) : (
            <>
              <span className="grow px-2 text-sm text-muted">{t.pause}</span>
              {([[15, "15 min"], [60, "1 h"], [null, t.untilRestart]] as const).map(([minutes, label]) => (
                <button key={label} type="button" disabled={busy} onClick={() => void pause(minutes)} className="btn bg-paper hover:bg-line">
                  {label}
                </button>
              ))}
            </>
          )}
        </div>
      )}

      <h3 className="px-1 text-sm font-bold">{t.recentDetections}</h3>
      <ul className="min-h-0 grow space-y-2 overflow-y-auto overscroll-contain">
        {caught.length === 0 && <li className="rounded-2xl bg-surface p-6 text-center text-muted">{t.nothingYet}</li>}
        {caught.map((c) => (
          <li key={c.id} className="flex items-start gap-3 rounded-2xl bg-surface p-4">
            <span className={`shrink-0 rounded-md px-2 py-1 text-xs font-bold ${TONE[c.outcome]}`}>{outcome[c.outcome]}</span>
            <div className="min-w-0 grow">
              <p className="truncate font-bold select-text">{c.name}</p>
              <Path value={c.path} className="text-sm text-muted" />
              {c.command && <p className="truncate font-mono text-xs text-muted select-text" title={c.command}>{c.command}</p>}
              {c.reason && <p className="mt-1 text-sm">{c.reason[lang]}</p>}
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
});
