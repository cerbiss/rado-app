import { memo, useEffect, useRef, useState } from "react";
import { onPinNeeded } from "./api";
import type { Words } from "./i18n";

/** Asks for the tamper PIN when the service wants it. */
export const PinPrompt = memo(function PinPrompt({ t }: { t: Words }) {
  const [answer, setAnswer] = useState<((pin: string | null) => void) | null>(null);
  const [pin, setPin] = useState("");
  const dialog = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    onPinNeeded(
      () =>
        new Promise((resolve) => {
          setPin("");
          setAnswer(() => resolve);
        }),
    );
  }, []);

  useEffect(() => {
    if (answer) dialog.current?.showModal();
  }, [answer]);

  function reply(value: string | null) {
    answer?.(value);
    setAnswer(null);
    dialog.current?.close();
  }

  return (
    <dialog ref={dialog} onCancel={() => reply(null)} className="m-auto rounded-3xl border border-line bg-surface p-6 text-ink backdrop:bg-night/70">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          reply(pin || null);
        }}
        className="flex w-72 flex-col gap-3"
      >
        <label className="flex flex-col gap-2 font-bold">
          {t.enterPin}
          <input type="password" autoFocus value={pin} onChange={(e) => setPin(e.target.value)} className="rounded-xl bg-paper px-3 py-2 font-normal" />
        </label>
        <div className="flex justify-end gap-2">
          <button type="button" onClick={() => reply(null)} className="btn bg-paper hover:bg-line">
            {t.cancel}
          </button>
          <button type="submit" className="btn bg-sun text-night hover:bg-sun-deep">
            {t.confirm}
          </button>
        </div>
      </form>
    </dialog>
  );
});
