import { useEffect, useState } from "react";
import { api, type Config, type DefinitionsStatus, type FeedStatus } from "./api";
import type { Lang, Words } from "./i18n";
import { Flash, Trash } from "./icons";
import { Choice, Section } from "./settingsParts";

/**
 * The sources the engine knows by id, as listed in `rado-core/src/feeds.rs` (CATALOGUE).
 * YARA Forge is not one of them: it is always on and follows the rule set.
 */
const CATALOGUE: { id: string; name: string; kind: "rules" | "hashes" | "signers"; elastic?: boolean; needsKey?: boolean }[] = [
  { id: "neo23x0-yara", name: "Neo23x0 signature-base", kind: "rules" },
  { id: "reversinglabs-yara", name: "ReversingLabs YARA rules", kind: "rules" },
  { id: "elastic-protections", name: "Elastic protections artifacts", kind: "rules", elastic: true },
  { id: "abusech-malwarebazaar", name: "abuse.ch MalwareBazaar SHA-256", kind: "hashes", needsKey: true },
  { id: "abusech-threatfox", name: "abuse.ch ThreatFox", kind: "hashes", needsKey: true },
  { id: "abusech-cscb", name: "abuse.ch Code Signing Certificate Blocklist", kind: "signers", needsKey: true },
];

const URL_LIMIT = 2048;
type CustomList = "custom_yara_urls" | "custom_hash_urls";
type Change = (edit: (next: Config) => void) => void;
type Update = { step: "idle" } | { step: "running" } | { step: "done"; partial: boolean } | { step: "error"; message: string };

function Badge({ children }: { children: string }) {
  return <span className="rounded-md bg-sun-soft px-2 py-0.5 text-xs font-bold text-sun">{children}</span>;
}

/** What one source last did: state, how much came from it, and what went wrong. */
function FeedState({ t, date, on, status, kind }: { t: Words; date: Intl.DateTimeFormat; on: boolean; status?: FeedStatus; kind: "rules" | "hashes" | "signers" }) {
  if (!on) return <p className="text-xs text-muted">{t.feedOff}</p>;
  const needsKey = status?.state === "needs key";
  const failed = !!status?.error && !needsKey;
  const counts = { rules: t.feedRules, hashes: t.feedHashes, signers: t.feedSigners };
  return (
    <>
      <p className="flex flex-wrap gap-x-3 text-xs text-muted tabular-nums">
        <span className={`font-bold ${failed ? "text-danger" : needsKey ? "text-sun" : status?.updated ? "text-safe" : ""}`}>
          {failed ? t.feedFailed : needsKey ? t.feedNeedsKey : status?.updated ? t.feedCurrent : t.feedPending}
        </span>
        {status?.updated ? (
          <>
            <span>{counts[kind].replace("{n}", String(status.items))}</span>
            {status.skipped > 0 && <span>{t.feedSkipped.replace("{n}", String(status.skipped))}</span>}
            <span>{t.lastUpdated.replace("{when}", date.format(status.updated * 1000))}</span>
          </>
        ) : null}
      </p>
      {failed && <p className="text-xs break-words text-danger select-text">{status.error}</p>}
    </>
  );
}

/** Extra HTTPS addresses of one kind: listed, removed and added. */
function CustomSources({ t, label, urls, feeds, date, kind, onChange }: {
  t: Words;
  label: string;
  urls: string[];
  feeds: FeedStatus[];
  date: Intl.DateTimeFormat;
  kind: "rules" | "hashes";
  onChange: (edit: (urls: string[]) => string[]) => void;
}) {
  const [url, setUrl] = useState("");
  const [bad, setBad] = useState(false);

  return (
    <div className="space-y-2 rounded-xl bg-paper px-4 py-3">
      <p className="text-sm font-semibold">{label}</p>
      {urls.map((u) => {
        const status = feeds.find((feed) => feed.name === u);
        return (
          <div key={u} className="flex items-center gap-3">
            <div className="min-w-0 grow">
              <p className="truncate text-sm select-text" title={u}>{u}</p>
              {status && <FeedState t={t} date={date} on status={status} kind={kind} />}
            </div>
            <button type="button" aria-label={`${t.remove}: ${u}`} onClick={() => onChange((all) => all.filter((x) => x !== u))} className="btn shrink-0 bg-surface hover:bg-line">
              <Trash size={16} />
            </button>
          </div>
        );
      })}
      <form
        noValidate
        className="flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          const next = url.trim();
          // The service refuses anything else: say so here, before asking for an administrator.
          if (!next.startsWith("https://") || next.length <= "https://".length || next.length > URL_LIMIT) return setBad(true);
          setBad(false);
          setUrl("");
          if (!urls.includes(next)) onChange((all) => (all.includes(next) ? all : [...all, next]));
        }}
      >
        <input
          type="url"
          aria-label={label}
          aria-invalid={bad}
          placeholder="https://"
          maxLength={URL_LIMIT}
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          className="min-w-0 grow rounded-xl bg-surface px-3 py-2 text-sm"
        />
        <button type="submit" disabled={!url.trim()} className="btn bg-surface hover:bg-line">
          {t.addUrl}
        </button>
      </form>
      {bad && <p role="alert" className="text-xs text-danger">{t.badUrl}</p>}
    </div>
  );
}

type Props = {
  t: Words;
  lang: Lang;
  config: Config;
  /** Whether the background service holds the settings, and asks for an administrator. */
  service: boolean;
  change: Change;
  onError: (e: unknown) => void;
  explain: (e: unknown) => string;
};

/** Where detection rules and blocklists come from, and how each source is doing. */
export function RuleDefinitions({ t, lang, config, service, change, onError, explain }: Props) {
  const [definitions, setDefinitions] = useState<DefinitionsStatus | null>(null);
  const [update, setUpdate] = useState<Update>({ step: "idle" });

  useEffect(() => {
    api.definitionsStatus().then((d) => d && setDefinitions(d)).catch(onError);
  }, [onError]);

  const date = new Intl.DateTimeFormat(lang, { dateStyle: "short", timeStyle: "short" });
  const feeds = definitions?.feeds ?? [];
  const status = (id: string) => feeds.find((feed) => feed.id === id);
  const enabled = config.updates.feeds;

  async function updateNow() {
    setUpdate({ step: "running" });
    try {
      // An update done through the administrator prompt answers without data: ask again.
      const next = (await api.definitionsUpdate()) ?? (await api.definitionsStatus());
      setDefinitions(next);
      const on = (feed: FeedStatus) => feed.id === "yara-forge" || enabled.includes(feed.id) || feed.id.startsWith("custom-");
      setUpdate({ step: "done", partial: next.feeds.some((feed) => feed.state === "failed" && on(feed)) });
    } catch (e) {
      setUpdate({ step: "error", message: explain(e) });
      // The reasons are recorded per source even when the update as a whole fails.
      api.definitionsStatus().then((d) => d && setDefinitions(d)).catch(onError);
    }
  }

  const [key, setKey] = useState("");

  async function saveKey(next: string | null) {
    try {
      await api.feedKeySet(next);
      setKey("");
      const fresh = await api.definitionsStatus();
      if (fresh) setDefinitions(fresh);
    } catch (e) {
      onError(e);
    }
  }

  const custom = (list: CustomList) =>(edit: (urls: string[]) => string[]) => change((c) => void (c.updates[list] = edit(c.updates[list])));

  return (
    <Section icon={<Flash size={22} />} title={t.definitions}>
      <p className="text-muted tabular-nums">{definitions?.loaded ? t.rulesLoaded.replace("{n}", String(definitions.loaded)) : t.noDefinitions}</p>
      {definitions && (
        <p className="px-1 text-xs text-muted tabular-nums">
          {t.hashesLoaded.replace("{n}", String(definitions.hashes))} · {t.certsLoaded.replace("{n}", String(definitions.certs))} ·{" "}
          {definitions.updated ? t.lastUpdated.replace("{when}", date.format(definitions.updated * 1000)) : t.neverUpdated}
        </p>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" disabled={update.step === "running"} onClick={() => void updateNow()} className="btn bg-sun text-night hover:bg-sun-deep">
          {update.step === "running" ? t.updating : t.update}
        </button>
        <p role="status" className={update.step === "idle" ? "hidden" : `min-w-0 grow basis-52 text-sm break-words ${update.step === "error" ? "text-danger" : update.step === "done" && update.partial ? "text-sun" : "text-muted"}`}>
          {update.step === "running" && t.updateRunning}
          {update.step === "done" && (update.partial ? t.updatePartial : t.updateDone)}
          {update.step === "error" && t.updateFailed.replace("{error}", update.message)}
        </p>
      </div>
      <Choice
        label={t.autoUpdate}
        value={config.updates.community_rules}
        options={[["daily", t.daily], ["weekly", t.weekly], ["manual", t.manual]]}
        onChange={(v) => change((c) => void (c.updates.community_rules = v))}
      />
      <Choice
        label={t.ruleSet}
        value={config.updates.rule_set}
        options={[["core", t.ruleSetCore], ["extended", t.ruleSetExtended], ["full", t.ruleSetFull]]}
        onChange={(v) => change((c) => void (c.updates.rule_set = v))}
      />

      <h3 className="px-1 pt-3 text-sm font-bold">{t.sources}</h3>
      {service && <p className="px-1 text-xs text-muted">{t.sourcesAdmin}</p>}
      <ul className="space-y-1">
        <li className="rounded-xl bg-paper px-4 py-3">
          <p className="flex flex-wrap items-center gap-2 text-sm font-semibold">
            YARA Forge
            <span className="rounded-md bg-line px-2 py-0.5 text-xs font-bold text-muted">{t.feedAlways}</span>
          </p>
          <FeedState t={t} date={date} on status={status("yara-forge")} kind="rules" />
        </li>
        {CATALOGUE.map((feed) => {
          const on = enabled.includes(feed.id);
          return (
            <li key={feed.id} className="flex items-start gap-3 rounded-xl bg-paper px-4 py-3">
              <input
                type="checkbox"
                role="switch"
                aria-label={feed.name}
                checked={on}
                onChange={(e) => {
                  const wanted = e.target.checked;
                  change((c) => {
                    const others = c.updates.feeds.filter((id) => id !== feed.id);
                    c.updates.feeds = wanted ? [...others, feed.id] : others;
                  });
                }}
                className="switch"
              />
              <div className="min-w-0 grow">
                <p className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                  {feed.name}
                  {feed.elastic && <Badge>{t.elasticBadge}</Badge>}
                  {feed.needsKey && <Badge>{t.keyBadge}</Badge>}
                </p>
                {feed.elastic && <p className="text-xs text-muted">{t.elasticNote}</p>}
                <FeedState t={t} date={date} on={on} status={status(feed.id)} kind={feed.kind} />
              </div>
            </li>
          );
        })}
      </ul>
      <p className="px-1 text-xs text-muted">{t.keyNote}</p>
      <form
        className="flex flex-wrap items-center gap-2 px-1"
        onSubmit={(e) => {
          e.preventDefault();
          if (key.trim()) void saveKey(key.trim());
        }}
      >
        <input
          type="password"
          autoComplete="off"
          aria-label={t.keyLabel}
          placeholder={t.keyLabel}
          value={key}
          onChange={(e) => setKey(e.target.value)}
          className="min-w-0 grow rounded-xl bg-paper px-3 py-2 text-sm"
        />
        <button type="submit" disabled={!key.trim()} className="btn bg-paper hover:bg-line">
          {t.keySave}
        </button>
        {definitions?.abuseKeySet && (
          <>
            <span className="text-xs text-muted">{t.keySaved}</span>
            <button type="button" onClick={() => void saveKey(null)} className="btn bg-paper hover:bg-line">
              {t.remove}
            </button>
          </>
        )}
      </form>

      <h3 className="px-1 pt-3 text-sm font-bold">{t.customSources}</h3>
      <CustomSources t={t} label={t.customYara} kind="rules" urls={config.updates.custom_yara_urls} feeds={feeds} date={date} onChange={custom("custom_yara_urls")} />
      <CustomSources t={t} label={t.customHash} kind="hashes" urls={config.updates.custom_hash_urls} feeds={feeds} date={date} onChange={custom("custom_hash_urls")} />
    </Section>
  );
}
