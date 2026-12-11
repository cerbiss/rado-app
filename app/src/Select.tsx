import { AnimatePresence, motion } from "motion/react";
import { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties, type KeyboardEvent } from "react";
import { createPortal } from "react-dom";

type Props<T extends string> = {
  label: string;
  value: T;
  options: [T, string][];
  onChange: (value: T) => void;
  className?: string;
};

const ROW = 36;

/** The app's own dropdown: the native list cannot be styled or animated. */
export function Select<T extends string>({ label, value, options, onChange, className = "" }: Props<T>) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const [place, setPlace] = useState<{ style: CSSProperties; up: boolean }>({ style: {}, up: false });
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const id = useId();
  const current = options.findIndex(([option]) => option === value);

  function show() {
    setActive(Math.max(current, 0));
    setOpen(true);
  }

  function pick(index: number) {
    setOpen(false);
    if (options[index][0] !== value) onChange(options[index][0]);
  }

  // Drawn over the page, so a scrolling panel cannot cut it off; opens upwards near the bottom.
  useLayoutEffect(() => {
    if (!open || !button.current) return;
    const box = button.current.getBoundingClientRect();
    const height = options.length * ROW + 14;
    const up = box.bottom + height + 8 > innerHeight && box.top > height;
    setPlace({
      up,
      style: {
        right: innerWidth - box.right,
        minWidth: Math.max(box.width, 150),
        ...(up ? { bottom: innerHeight - box.top + 6 } : { top: box.bottom + 6 }),
      },
    });
  }, [open, options.length]);

  useEffect(() => {
    if (!open) return;
    const close = (e: Event) => {
      const target = e.target as Node;
      if (!button.current?.contains(target) && !list.current?.contains(target)) setOpen(false);
    };
    const resized = () => setOpen(false);
    addEventListener("pointerdown", close, true);
    addEventListener("scroll", close, true);
    addEventListener("resize", resized);
    return () => {
      removeEventListener("pointerdown", close, true);
      removeEventListener("scroll", close, true);
      removeEventListener("resize", resized);
    };
  }, [open]);

  function keys(e: KeyboardEvent) {
    if (!open) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        show();
      }
      return;
    }
    const last = options.length - 1;
    const moves: Record<string, number> = { ArrowDown: Math.min(active + 1, last), ArrowUp: Math.max(active - 1, 0), Home: 0, End: last };
    if (e.key in moves) {
      e.preventDefault();
      setActive(moves[e.key]);
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      pick(active);
    } else if (e.key === "Escape") {
      e.preventDefault();
      setOpen(false);
    } else if (e.key === "Tab") {
      setOpen(false);
    }
  }

  return (
    <>
      <button
        ref={button}
        type="button"
        role="combobox"
        aria-label={label}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        aria-activedescendant={open ? `${id}-${active}` : undefined}
        onClick={() => (open ? setOpen(false) : show())}
        onKeyDown={keys}
        className={`flex min-h-9 items-center justify-between gap-3 rounded-xl border bg-line px-3 py-1.5 text-sm font-semibold transition-colors ${open ? "border-sun" : "border-transparent hover:border-graphite"} ${className}`}
      >
        <span>{options[current]?.[1]}</span>
        <motion.svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true" animate={{ rotate: open ? 180 : 0 }}>
          <path d="m2 4.5 4 4 4-4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
        </motion.svg>
      </button>
      {createPortal(
        <AnimatePresence>
          {open && (
            <motion.ul
              ref={list}
              id={id}
              role="listbox"
              aria-label={label}
              style={{ ...place.style, originY: place.up ? 1 : 0 }}
              initial={{ opacity: 0, scaleY: 0.6, y: place.up ? 8 : -8 }}
              animate={{ opacity: 1, scaleY: 1, y: 0 }}
              exit={{ opacity: 0, scaleY: 0.8, transition: { duration: 0.12 } }}
              transition={{ type: "spring", stiffness: 520, damping: 34 }}
              className="fixed z-50 rounded-2xl border border-line bg-surface p-1.5 shadow-2xl shadow-night"
            >
              {options.map(([option, text], i) => (
                <motion.li
                  key={option}
                  id={`${id}-${i}`}
                  role="option"
                  aria-selected={option === value}
                  initial={{ opacity: 0, x: -8 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ delay: 0.025 * i }}
                  onPointerMove={() => setActive(i)}
                  // Keeps the keyboard on the button.
                  onPointerDown={(e) => e.preventDefault()}
                  onClick={() => pick(i)}
                  style={{ height: ROW }}
                  className={`flex cursor-pointer items-center justify-between gap-4 rounded-xl px-3 text-sm ${i === active ? "bg-line" : ""} ${option === value ? "font-bold text-sun" : ""}`}
                >
                  {text}
                  {option === value && <span aria-hidden="true">✓</span>}
                </motion.li>
              ))}
            </motion.ul>
          )}
        </AnimatePresence>,
        document.body,
      )}
    </>
  );
}
