import { open } from "@tauri-apps/plugin-dialog";
import { memo, useEffect, useState } from "react";
import { api } from "./api";
import type { Words } from "./i18n";
import { EyeSlash, FolderOpen, Trash } from "./icons";
import { Path } from "./parts";

type Props = { t: Words };

/** Folders and files RADO is told to leave alone. Saved immediately. */
export const ExclusionsView = memo(function ExclusionsView({ t }: Props) {
  const [exclusions, setExclusions] = useState<string[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .config()
      .then((config) => setExclusions(config.exclusions.folders))
      .catch((e) => setError(String(e)));
  }, []);

  async function change(edit: (folders: string[]) => string[]) {
    setError("");
    try {
      await api.changeConfig((config) => void (config.exclusions.folders = edit(config.exclusions.folders)));
    } catch (e) {
      setError(String(e));
    }
    setExclusions((await api.config()).exclusions.folders);
  }

  async function add() {
    const path = await open({ directory: true, multiple: false });
    if (typeof path !== "string" || exclusions.includes(path)) return;
    await change((folders) => [...folders, path]);
  }

  return (
    <div className="stagger flex min-h-0 grow flex-col gap-3">
      <div className="flex items-center gap-4 rounded-3xl bg-surface p-5">
        <EyeSlash size={32} className="shrink-0 text-muted" />
        <div className="min-w-0 grow">
          <h2 className="display text-2xl">{t.exclusionsTitle}</h2>
          <p className="mt-1 text-muted">{t.exclusionsBody}</p>
        </div>
        <button type="button" onClick={() => void add()} className="btn shrink-0 bg-paper hover:bg-line">
          <FolderOpen size={17} />
          {t.addFolder}
        </button>
      </div>

      {error && <p className="rounded-xl bg-danger-soft px-4 py-3 font-semibold text-danger">{error}</p>}

      <ul className="min-h-0 grow space-y-2 overflow-y-auto overscroll-contain">
        {exclusions.length === 0 && <li className="rounded-2xl bg-surface p-6 text-center text-muted">{t.noExclusions}</li>}
        {exclusions.map((path) => (
          <li key={path} className="flex items-center gap-4 rounded-2xl bg-surface p-4">
            <FolderOpen size={24} className="shrink-0 text-muted" />
            <Path value={path} className="grow" />
            <button
              type="button"
              aria-label={t.remove}
              onClick={() => void change((folders) => folders.filter((p) => p !== path))}
              className="btn shrink-0 bg-paper hover:bg-line"
            >
              <Trash size={16} />
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
});
