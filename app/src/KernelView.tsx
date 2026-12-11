import { memo, useState, type ReactNode } from "react";
import { api, type DriverFinding, type Integrity, type KernelAudit } from "./api";
import type { Lang, Words } from "./i18n";
import { Cpu, Danger } from "./icons";
import { Path } from "./parts";

type Props = { t: Words; lang: Lang };

function Badge({ children, tone = "muted" }: { children: ReactNode; tone?: "danger" | "muted" }) {
  return (
    <span className={`shrink-0 rounded-md px-2 py-0.5 text-xs font-bold ${tone === "danger" ? "bg-danger-soft text-danger" : "bg-line text-muted"}`}>
      {children}
    </span>
  );
}

function Flag({ t, label, value }: { t: Words; label: string; value: boolean | null }) {
  const state = value === null ? "?" : value ? t.protectionOn : t.protectionOff;
  return (
    <span className="flex items-center gap-1.5 rounded-lg bg-line px-2.5 py-1 text-xs">
      <span className={`size-2 rounded-full ${value ? "bg-safe" : value === false ? "bg-danger" : "bg-muted"}`} />
      <span className="text-muted">{label}</span>
      <span className="font-bold">{state}</span>
    </span>
  );
}

const Driver = memo(function Driver({ t, lang, d }: { t: Words; lang: Lang; d: DriverFinding }) {
  return (
    <li className="rounded-2xl bg-surface p-4">
      <div className="flex items-center gap-3">
        <Cpu size={28} className={`shrink-0 ${d.risk > 0 ? "text-danger" : "text-muted"}`} />
        <div className="min-w-0 grow">
          <p className="truncate font-bold select-text">{d.name}</p>
          <Path value={d.path ?? "?"} className="text-sm text-muted" />
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          {d.byovd && <Badge tone="danger">{t.byovd}</Badge>}
          {d.unregistered && <Badge tone="danger">{t.unregistered}</Badge>}
          {d.masquerade && <Badge tone="danger">{t.masquerade}</Badge>}
          {d.signed === false && <Badge>{t.unsignedDriver}</Badge>}
        </div>
        <span className={`w-10 shrink-0 text-right font-bold tabular-nums ${d.risk > 0 ? "text-danger" : "text-muted"}`}>{d.risk > 0 ? `+${d.risk}` : ""}</span>
      </div>
      {d.reasons.length > 0 && (
        <ul className="mt-2 space-y-1 pl-10 text-sm text-muted">
          {d.reasons.map((r) => (
            <li key={r.fr} className="select-text">
              {r[lang]}
            </li>
          ))}
        </ul>
      )}
    </li>
  );
});

/** Read-only kernel and driver audit, coloured by risk. */
export default memo(function KernelView({ t, lang }: Props) {
  const [audit, setAudit] = useState<KernelAudit | null>(null);
  const [integrity, setIntegrity] = useState<Integrity | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [flaggedOnly, setFlaggedOnly] = useState(true);

  async function run() {
    setBusy(true);
    setError("");
    try {
      const result = await api.kernelAudit();
      setAudit(result);
      setIntegrity(result.integrity);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  const drivers = audit?.drivers.filter((d) => !flaggedOnly || d.risk > 0) ?? [];

  return (
    <div className="stagger flex min-h-0 grow flex-col gap-3">
      <div className="flex items-center gap-4 rounded-3xl bg-surface p-5">
        <Danger size={36} className={`shrink-0 ${integrity && (integrity.test_signing || integrity.hvci === false) ? "text-danger" : "text-muted"}`} />
        <div className="min-w-0 grow">
          <h2 className="display text-2xl">{t.kernelTitle}</h2>
          {integrity ? (
            <div className="mt-2 flex flex-wrap gap-1.5">
              <Flag t={t} label={t.secureBoot} value={integrity.secure_boot} />
              <Flag t={t} label={t.testSigning} value={integrity.test_signing} />
              <Flag t={t} label={t.hvci} value={integrity.hvci} />
              <Flag t={t} label={t.driverBlocklist} value={integrity.vulnerable_driver_blocklist} />
              <Flag t={t} label={t.deviceGuard} value={integrity.device_guard} />
            </div>
          ) : (
            <p className="mt-1 text-muted">{t.integrity}</p>
          )}
        </div>
        <button type="button" disabled={busy} onClick={() => void run()} className="btn shrink-0 bg-sun text-night hover:bg-sun-deep">
          {busy ? t.auditing : t.runAudit}
        </button>
      </div>

      {error && <p className="rounded-xl bg-danger-soft px-4 py-3 font-semibold text-danger">{error}</p>}
      {audit && !audit.elevated && <p className="rounded-xl bg-sun-soft px-4 py-2 text-sm text-sun">{t.notElevated}</p>}

      {audit && (
        <>
          <div className="flex items-center gap-3 px-1 text-sm">
            <span className="font-bold tabular-nums">{t.driversSeen.replace("{n}", String(audit.drivers.length)).replace("{f}", String(audit.drivers.filter((d) => d.risk > 0).length))}</span>
            <button type="button" onClick={() => setFlaggedOnly(!flaggedOnly)} className={`rounded-md px-2 py-1 text-xs font-bold ${flaggedOnly ? "bg-line" : ""}`}>
              {t.flaggedOnly}
            </button>
            <button type="button" onClick={() => setFlaggedOnly(false)} className={`rounded-md px-2 py-1 text-xs font-bold ${!flaggedOnly ? "bg-line" : ""}`}>
              {t.allDrivers}
            </button>
          </div>
          <ul className="min-h-0 grow space-y-2 overflow-y-auto overscroll-contain">
            {drivers.length === 0 && <li className="rounded-2xl bg-surface p-6 text-center text-muted">{t.noDriverIssues}</li>}
            {drivers.map((d) => (
              <Driver key={`${d.name}-${d.path ?? ""}`} t={t} lang={lang} d={d} />
            ))}
          </ul>
        </>
      )}
    </div>
  );
});
