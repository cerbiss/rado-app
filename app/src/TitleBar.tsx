import { getCurrentWindow } from "@tauri-apps/api/window";
import { memo, useEffect, useState } from "react";
import { Mark } from "./parts";

const appWindow = getCurrentWindow();

const control =
  "flex h-full w-11 items-center justify-center text-muted transition-colors hover:bg-line hover:text-ink";
const close = "flex h-full w-11 items-center justify-center text-muted transition-colors hover:bg-danger hover:text-white";

/** The window's own title bar: drag to move, double-click to maximize, custom controls. */
export const TitleBar = memo(function TitleBar() {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    const sync = () => void appWindow.isMaximized().then(setMaximized);
    sync();
    const unlisten = appWindow.onResized(sync);
    return () => void unlisten.then((off) => off());
  }, []);

  return (
    <div
      data-tauri-drag-region
      onDoubleClick={(e) => {
        if ((e.target as HTMLElement).closest("button")) return;
        void appWindow.toggleMaximize();
      }}
      className="flex h-10 shrink-0 items-center border-b border-line bg-paper pl-4"
    >
      <div data-tauri-drag-region className="display flex items-center gap-2.5 text-sm tracking-wide">
        <Mark size={18} />
        RADO
      </div>

      <div className="ml-auto flex h-full items-stretch">
        <button type="button" aria-label="Minimize" title="Minimize" onClick={() => void appWindow.minimize()} className={control}>
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <path d="M3.5 8H12.5" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
          </svg>
        </button>
        <button
          type="button"
          aria-label={maximized ? "Restore" : "Maximize"}
          title={maximized ? "Restore" : "Maximize"}
          onClick={() => void appWindow.toggleMaximize()}
          className={control}
        >
          {maximized ? (
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <rect x="3" y="5" width="8" height="8" rx="1.2" stroke="currentColor" strokeWidth="1.2" />
              <path d="M5.5 5V4.2C5.5 3.54 6.04 3 6.7 3H11.8C12.46 3 13 3.54 13 4.2V9.3C13 9.96 12.46 10.5 11.8 10.5H11" stroke="currentColor" strokeWidth="1.2" />
            </svg>
          ) : (
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <rect x="3.5" y="3.5" width="9" height="9" rx="1.2" stroke="currentColor" strokeWidth="1.2" />
            </svg>
          )}
        </button>
        <button type="button" aria-label="Close" title="Close" onClick={() => void appWindow.close()} className={close}>
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <path d="M4 4L12 12M12 4L4 12" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
          </svg>
        </button>
      </div>
    </div>
  );
});
