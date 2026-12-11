import { AnimatePresence, motion } from "motion/react";
import { memo, useMemo, useState } from "react";
import type { QuarantineEntry } from "./api";
import type { Lang, Words } from "./i18n";
import { Box, Rotate, Trash } from "./icons";
import { fileName, Path } from "./parts";

type Props = {
  t: Words;
  lang: Lang;
  items: QuarantineEntry[];
  onRestore: (item: QuarantineEntry) => void;
  onDelete: (id: string) => void;
};

type RowProps = Omit<Props, "items" | "lang"> & {
  item: QuarantineEntry;
  date: Intl.DateTimeFormat;
  confirming: boolean;
  setConfirming: (id: string | null) => void;
};

const Row = memo(function Row({ t, item, date, confirming, setConfirming, onRestore, onDelete }: RowProps) {
  return (
    <motion.li layout exit={{ opacity: 0, scale: 0.97 }} className="flex items-center gap-4 rounded-2xl bg-surface p-4">
      <Box size={34} className="shrink-0" />
      <div className="min-w-0 grow">
        <p className="truncate font-bold select-text">{fileName(item.origin)}</p>
        <Path value={item.origin} className="text-sm text-muted" />
        <p className="mt-1 text-sm text-muted">
          <span className="select-text">{item.threat}</span>
          <span className="ml-3 tabular-nums">{date.format(item.quarantinedAt * 1000)}</span>
        </p>
      </div>
      <button type="button" onClick={() => onRestore(item)} className="btn bg-paper hover:bg-line">
        <Rotate size={17} />
        {t.restore}
      </button>
      <button
        type="button"
        onClick={() => (confirming ? onDelete(item.id) : setConfirming(item.id))}
        onBlur={() => setConfirming(null)}
        className={`btn ${confirming ? "bg-danger text-white" : "bg-paper hover:bg-line"}`}
      >
        <Trash size={17} />
        {confirming ? t.confirm : t.remove}
      </button>
    </motion.li>
  );
});

export const QuarantineView = memo(function QuarantineView({ t, lang, items, onRestore, onDelete }: Props) {
  // Deleting takes two presses: it cannot be undone.
  const [confirming, setConfirming] = useState<string | null>(null);
  const date = useMemo(() => new Intl.DateTimeFormat(lang, { dateStyle: "medium", timeStyle: "short" }), [lang]);

  if (!items.length) {
    return (
      <div className="stagger flex grow flex-col items-center justify-center gap-4 rounded-3xl bg-surface p-10 text-center">
        <Box size={80} className="text-muted" />
        <h1 className="display text-2xl">{t.empty}</h1>
        <p className="text-muted">{t.emptyBody}</p>
      </div>
    );
  }

  return (
    <ul className="min-h-0 grow space-y-2 overflow-y-auto overscroll-contain">
      <AnimatePresence initial={false}>
        {items.map((item) => (
          <Row
            key={item.id}
            t={t}
            item={item}
            date={date}
            confirming={confirming === item.id}
            setConfirming={setConfirming}
            onRestore={onRestore}
            onDelete={onDelete}
          />
        ))}
      </AnimatePresence>
    </ul>
  );
});
