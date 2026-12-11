import { memo, useCallback, useEffect, useState } from "react";
import { api, onEvent, Refused, type Config, type Status } from "./api";
import type { Lang, Words } from "./i18n";
import { CommandPrompt, Flash, Globe, ShieldTick } from "./icons";
import { RuleDefinitions } from "./RuleDefinitions";
import { Select } from "./Select";
import { Choice, Section, Toggle } from "./settingsParts";

type Props = { t: Words; lang: Lang; setLang: (lang: Lang) => void };

/** Why a change did not happen, in the user's words. Anything else is shown as sent. */
function explain(t: Words, e: unknown) {
  const code = e instanceof Refused ? e.code : undefined;
  const text = String(e);
  if (code === "needs_admin") return t.needsAdmin;
  if (code === "needs_pin") return t.pinNeeded;
  if (code === "wrong_pin") return t.wrongPin;
  if (code === "busy" && text.startsWith("Too many wrong PINs")) return t.tooManyPins;
  // What the elevated helper's launcher reports (rado-svc/src/elevate.rs).
  if (text === "Cancelled") return t.adminCancelled;
  if (text === "The change was not made") return t.adminFailed;
  if (text === "The RADO service program is not installed") return t.adminMissing;
  return text;
}

const DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"] as const;

/** Everything stored in config.toml that has a switch, and where it lives. */
export default memo(function SettingsView({ t, lang, setLang }: Props) {
  const [config, setConfig] = useState<Config | null>(null);
  const [status, setStatus] = useState<Status | null>(null);
  const [startup, setStartup] = useState(false);
  const [pin, setPin] = useState("");
  const [message, setMessage] = useState<{ text: string; bad?: boolean } | null>(null);

  const explained = useCallback((e: unknown) => explain(t, e), [t]);
  const failed = useCallback((e: unknown) => setMessage({ text: explain(t, e), bad: true }), [t]);

  const reload = useCallback(async () => {
    try {
      setConfig(await api.config());
      setStatus(await api.status());
      setStartup(await api.startupGet());
    } catch (e) {
      failed(e);
    }
  }, [failed]);

  useEffect(() => {
    void reload();
    const events = onEvent((e) => {
      if (e.event === "config_changed") void reload();
    });
    return () => void events.then((off) => off());
  }, [reload]);

  /** Runs a change, says what happened, and shows what is actually stored now. */
  async function run(action: () => Promise<unknown>) {
    setMessage(null);
    try {
      await action();
      setMessage({ text: t.saved });
    } catch (e) {
      failed(e);
    }
    await reload();
  }
  const change = (edit: (next: Config) => void) => void run(() => api.changeConfig(edit));

  const date = new Intl.DateTimeFormat(lang, { weekday: "short", hour: "2-digit", minute: "2-digit" });

  return (
    <div className="min-h-0 grow space-y-4 overflow-y-auto overscroll-contain pb-2">
      {message && (
        <p role={message.bad ? "alert" : "status"} className={`sticky top-0 z-10 rounded-xl px-4 py-2 text-sm ${message.bad ? "bg-danger-soft font-semibold text-danger" : "bg-line"}`}>
          {message.text}
        </p>
      )}

      <Section icon={<Globe size={22} />} title={t.language}>
        <div className="flex gap-2">
          {(["en", "fr"] as const).map((id) => (
            <button key={id} type="button" onClick={() => setLang(id)} className={`btn ${lang === id ? "bg-sun text-night" : "bg-paper hover:bg-line"}`}>
              {id.toUpperCase()}
            </button>
          ))}
        </div>
        {config && (
          <>
            <Toggle label={t.movingBackground} checked={config.general.moving_background} onChange={(on) => change((c) => void (c.general.moving_background = on))} />
            <Choice
              label={t.notifications}
              value={config.general.notifications}
              options={[["all", t.notifyAll], ["threats", t.notifyThreats], ["silent", t.notifyNone]]}
              onChange={(v) => change((c) => void (c.general.notifications = v))}
            />
          </>
        )}
        <Toggle label={t.startWithWindows} checked={startup} onChange={(on) => void run(() => api.startupSet(on))} />
        <p className="px-4 text-xs text-muted">{t.trayNote}</p>
      </Section>

      {config && (
        <>
          <Section icon={<ShieldTick size={22} />} title={t.protection}>
            <p className="text-sm text-muted">{status?.mode === "service" ? t.modeService : t.modeLocal}</p>
            <Toggle label={t.watchFiles} checked={config.realtime.watch_files} onChange={(on) => change((c) => void (c.realtime.watch_files = on))} />
            <Toggle label={t.guardProcesses} checked={config.realtime.guard_processes} onChange={(on) => change((c) => void (c.realtime.guard_processes = on))} />
            <Choice
              label={t.autoQuarantine}
              value={config.quarantine.auto}
              options={[["off", t.autoOff], ["severe", t.autoSevere], ["likely", t.autoLikely]]}
              onChange={(v) => change((c) => void (c.quarantine.auto = v))}
            />
            <Choice
              label={t.sensitivity}
              value={config.scan.sensitivity}
              options={[["low", t.low], ["balanced", t.balanced], ["aggressive", t.aggressive]]}
              onChange={(v) => change((c) => void (c.scan.sensitivity = v))}
            />
          </Section>

          <Section icon={<Flash size={22} />} title={t.scheduled}>
            <div className="flex flex-wrap items-center gap-2">
              <div className="grow">
                <Toggle label={t.quickDaily} checked={config.schedule.quick.enabled} onChange={(on) => change((c) => void (c.schedule.quick.enabled = on))} />
              </div>
              <input
                type="time"
                aria-label={t.quickDaily}
                value={config.schedule.quick.at}
                onChange={(e) => e.target.value && change((c) => void (c.schedule.quick.at = e.target.value))}
                className="rounded-xl bg-paper px-3 py-2"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="grow">
                <Toggle label={t.fullWeekly} checked={config.schedule.full.enabled} onChange={(on) => change((c) => void (c.schedule.full.enabled = on))} />
              </div>
              <Select
                label={t.fullWeekly}
                value={config.schedule.full.day}
                options={DAYS.map((day, i) => [
                  day,
                  // 2024-01-01 was a Monday.
                  new Intl.DateTimeFormat(lang, { weekday: "long" }).format(new Date(2024, 0, 1 + i)),
                ])}
                onChange={(day) => change((c) => void (c.schedule.full.day = day))}
                className="min-h-10 w-40"
              />
              <input
                type="time"
                aria-label={t.fullWeekly}
                value={config.schedule.full.at}
                onChange={(e) => e.target.value && change((c) => void (c.schedule.full.at = e.target.value))}
                className="rounded-xl bg-paper px-3 py-2"
              />
            </div>
            <p className="px-1 text-xs text-muted">
              {status?.nextScheduledScan ? t.nextScan.replace("{when}", date.format(status.nextScheduledScan * 1000)) : t.noScheduled}
            </p>
          </Section>

          <RuleDefinitions
            t={t}
            lang={lang}
            config={config}
            service={status?.mode === "service"}
            change={change}
            onError={failed}
            explain={explained}
          />
        </>
      )}

      {status?.mode === "service" && (
        <Section icon={<ShieldTick size={22} />} title={t.tamperPin}>
          <p className="text-sm text-muted">{status.tamperPinSet ? t.pinIsSet : t.pinNotSet}</p>
          <form
            className="flex flex-wrap gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void run(() => api.setTamperPin(pin)).then(() => setPin(""));
            }}
          >
            <input type="password" minLength={4} maxLength={64} required aria-label={t.tamperPin} value={pin} onChange={(e) => setPin(e.target.value)} className="rounded-xl bg-paper px-3 py-2" />
            <button type="submit" className="btn bg-paper hover:bg-line">
              {t.setPin}
            </button>
            {status.tamperPinSet && (
              <button type="button" onClick={() => void run(() => api.setTamperPin(null))} className="btn bg-paper hover:bg-line">
                {t.remove}
              </button>
            )}
          </form>
        </Section>
      )}

      <Section icon={<CommandPrompt size={22} />} title={t.dataFolder}>
        <p className="font-mono text-sm break-all text-muted select-text">{status?.dataDir}</p>
      </Section>
    </div>
  );
});
