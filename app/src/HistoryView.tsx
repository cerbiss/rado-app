import { memo, useEffect, useMemo, useState } from "react";
import { api, type HistoryEntry } from "./api";
import type { Lang, Words } from "./i18n";
import { Rotate, Trash } from "./icons";
import { Path } from "./parts";

type Props = { t: Words; lang: Lang };

const Row = memo(function Row({ e, kind, date }: { e: HistoryEntry; kind: string; date: Intl.DateTimeFormat }) {
  return (
    <li className="flex items-center gap-4 rounded-2xl bg-surface p-4">
      <span className="w-24 shrink-0 rounded-md bg-line px-2 py-0.5 text-center text-xs font-bold">{kind}</span>
      <div className="min-w-0 grow">
        {/* A path keeps its file name in view; anything else is just cut. */}
        {/^[a-z]:\\/i.test(e.subject) ? <Path value={e.subject} className="font-bold" /> : <p className="truncate font-bold select-text">{e.subject}</p>}
        {e.detail && <p className="truncate text-sm text-muted select-text">{e.detail}</p>}
      </div>
      <span className="shrink-0 text-sm text-muted tabular-nums">{date.format(e.at * 1000)}</span>
    </li>
  );
});

/** Everything the engine recorded: scans, real-time events, updates. */
export default memo(function HistoryView({ t, lang }: Props) {
  const [events, setEvents] = useState<HistoryEntry[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    api.history().then(setEvents).catch((e) => setError(String(e)));
  }, []);

  async function clear() {
    try {
      await api.historyClear();
      setEvents(await api.history());
    } catch (e) {
      setError(String(e));
    }
  }

  const date = useMemo(() => new Intl.DateTimeFormat(lang, { dateStyle: "short", timeStyle: "short" }), [lang]);

  return (
    <div className="stagger flex min-h-0 grow flex-col gap-3">
      <div className="flex items-center gap-4 rounded-3xl bg-surface p-5">
        <Rotate size={32} className="shrink-0 text-muted" />
        <h2 className="display grow text-2xl">{t.historyTitle}</h2>
        <button type="button" onClick={() => void clear()} disabled={!events.length} className="btn bg-paper hover:bg-line">
          <Trash size={16} />
          {t.clearHistory}
        </button>
      </div>

      {error && <p className="rounded-xl bg-danger-soft px-4 py-3 font-semibold text-danger">{error}</p>}

      <ul className="min-h-0 grow space-y-2 overflow-y-auto overscroll-contain">
        {events.length === 0 && <li className="rounded-2xl bg-surface p-6 text-center text-muted">{t.nothingRecorded}</li>}
        {events.map((e) => (
          <Row key={e.id} e={e} kind={t.kinds[e.kind] ?? e.kind} date={date} />
        ))}
      </ul>
    </div>
  );
});
