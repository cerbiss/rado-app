import { getCurrentWindow } from "@tauri-apps/api/window";
import { memo, useEffect, useRef } from "react";

// The same drifting field as the RADO website, glyph for glyph.
const CELL_W = 13;
const CELL_H = 19;
const GLYPHS = [".", ":", "-", "+", "=", "*", "%", "#"];
// Dim for the field, brighter near the pointer, yellow where the scan band passes.
const INKS = ["#24272d", "#4a505a", "#5d5716"];
const PAPER = "#0f1012";
const FRAME = 1000 / 15;
// Squared, so a cell's distance is one multiply-add instead of a square root.
const NEAR = 130 * 130;

/** Hashing, easing and mixing are the same for every cell: they live outside the loop. */
function hash(a: number, b: number, c: number) {
  const h = Math.sin(a * 127.1 + b * 311.7 + c * 74.7) * 43758.5453;
  return h - Math.floor(h);
}

function ease(t: number) {
  return t * t * (3 - 2 * t);
}

function mix(a: number, b: number, t: number) {
  return a + (b - a) * t;
}

/** Smooth value noise in three dimensions, with no closures made per call. */
function noise(x: number, y: number, z: number) {
  const xi = Math.floor(x);
  const yi = Math.floor(y);
  const zi = Math.floor(z);
  const u = ease(x - xi);
  const v = ease(y - yi);
  const w = ease(z - zi);
  const low =
    mix(mix(hash(xi, yi, zi), hash(xi + 1, yi, zi), u), mix(hash(xi, yi + 1, zi), hash(xi + 1, yi + 1, zi), u), v);
  const high =
    mix(mix(hash(xi, yi, zi + 1), hash(xi + 1, yi, zi + 1), u), mix(hash(xi, yi + 1, zi + 1), hash(xi + 1, yi + 1, zi + 1), u), v);
  return mix(low, high, w);
}

/**
 * Says when the window stops and starts being seen. WebView2 does not reliably mark the page
 * hidden when its window is minimized or sent to the tray, so the window itself is asked:
 * when it is resized or changes focus, and once a second while it shows (an unfocused window
 * can be hidden without any event). Once hidden, nothing keeps running: an event wakes it.
 */
function watchShown(onChange: (shown: boolean) => void) {
  let shown = true;
  let done = false;
  let asked = 0;
  let timer: number | undefined;
  const offs: (() => void)[] = [];
  let app: ReturnType<typeof getCurrentWindow> | undefined;
  try {
    app = getCurrentWindow();
  } catch {
    // Not in the desktop shell: page visibility alone is enough.
  }

  function set(next: boolean) {
    if (!next) {
      window.clearInterval(timer);
      timer = undefined;
    } else if (app) {
      timer ??= window.setInterval(check, 1000);
    }
    if (next === shown) return;
    shown = next;
    onChange(next);
  }

  async function check() {
    const id = ++asked;
    let next = !document.hidden;
    if (next && app) {
      try {
        const [visible, minimized] = await Promise.all([app.isVisible(), app.isMinimized()]);
        next = visible && !minimized && !document.hidden;
      } catch {
        // The window could not be asked: trust the page.
      }
    }
    // Only the newest answer counts.
    if (!done && id === asked) set(next);
  }

  const wake = () => {
    if (!shown) void check();
  };
  document.addEventListener("visibilitychange", check);
  window.addEventListener("focus", check);
  document.addEventListener("pointerover", wake);
  for (const listening of [app?.onResized(check), app?.onFocusChanged(check)]) {
    void listening?.then((off) => (done ? off() : offs.push(off))).catch(() => {});
  }
  void check();

  return () => {
    done = true;
    window.clearInterval(timer);
    document.removeEventListener("visibilitychange", check);
    window.removeEventListener("focus", check);
    document.removeEventListener("pointerover", wake);
    offs.forEach((off) => off());
  };
}

/**
 * Drifting ASCII behind the window, with a slow scan band running through it. It keeps
 * moving while the window can be seen, focused or not, and stops entirely while the
 * window is hidden or minimized: no frames are scheduled for a picture nobody sees.
 *
 * Windows' "animation effects" switch is deliberately not followed: many PCs have it off for
 * speed, which left the field frozen. Settings has its own switch instead.
 */
export const AsciiField = memo(function AsciiField({ moving }: { moving: boolean }) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    const g = canvas?.getContext("2d");
    if (!canvas || !g) return;
    const scale = Math.min(window.devicePixelRatio || 1, 1.25);
    const pointer = { x: -999, y: -999 };

    // Every glyph in every ink is drawn once, then stamped: far cheaper than writing text.
    const atlas = document.createElement("canvas");
    const w = Math.ceil(CELL_W * scale);
    const h = Math.ceil(CELL_H * scale);
    atlas.width = w * GLYPHS.length;
    atlas.height = h * INKS.length;
    const a = atlas.getContext("2d")!;
    a.font = `${13 * scale}px Consolas, monospace`;
    a.textAlign = "center";
    a.textBaseline = "middle";
    INKS.forEach((ink, row) => {
      a.fillStyle = ink;
      GLYPHS.forEach((glyph, i) => a.fillText(glyph, i * w + w / 2, row * h + h / 2));
    });

    let columns = 0;
    let rows = 0;
    function resize() {
      canvas!.width = Math.round(window.innerWidth * scale);
      canvas!.height = Math.round(window.innerHeight * scale);
      columns = Math.ceil(window.innerWidth / CELL_W);
      rows = Math.ceil(window.innerHeight / CELL_H);
    }

    function draw(time: number) {
      g!.fillStyle = PAPER;
      g!.fillRect(0, 0, canvas!.width, canvas!.height);
      const t = time / 1000;
      // The band sweeps from left to right, tilted, again and again.
      const band = ((t * 0.07) % 1.4) * (columns + rows) - rows * 0.2;
      for (let y = 0; y < rows; y++) {
        const py = y * CELL_H - pointer.y;
        const py2 = py * py;
        for (let x = 0; x < columns; x++) {
          const value = noise(x * 0.075 - t * 0.12, y * 0.11 + t * 0.05, t * 0.22);
          if (value < 0.55) continue;
          const glyph = Math.min(GLYPHS.length - 1, Math.floor((value - 0.55) * 2.6 * GLYPHS.length));
          const px = x * CELL_W - pointer.x;
          const near = px * px + py2 < NEAR;
          const swept = Math.abs(x + y * 0.55 - band) < 2.2;
          const ink = swept ? 2 : near ? 1 : 0;
          g!.drawImage(atlas, glyph * w, ink * h, w, h, Math.round(x * CELL_W * scale), Math.round(y * CELL_H * scale), w, h);
        }
      }
    }

    resize();
    draw(4000);

    let frame = 0;
    let last = 0;
    let shown = true;
    function loop(now: number) {
      frame = requestAnimationFrame(loop);
      if (now - last < FRAME) return;
      last = now;
      draw(now);
    }
    function start() {
      if (moving && shown && !frame) frame = requestAnimationFrame(loop);
    }
    function stop() {
      cancelAnimationFrame(frame);
      frame = 0;
    }
    /** Follows a change of window size. Never draws a picture nobody sees. */
    function fit() {
      if (!shown || document.hidden || !window.innerWidth) return;
      if (canvas!.width === Math.round(window.innerWidth * scale) && canvas!.height === Math.round(window.innerHeight * scale)) return;
      resize();
      draw(last || 4000);
    }
    start();

    // A still picture needs no watching: it is only redrawn when the size changes.
    const unwatch = moving
      ? watchShown((next) => {
          shown = next;
          if (!next) return stop();
          fit();
          start();
        })
      : undefined;

    const move = (e: PointerEvent) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
    };
    window.addEventListener("resize", fit);
    window.addEventListener("pointermove", move);
    return () => {
      stop();
      unwatch?.();
      window.removeEventListener("resize", fit);
      window.removeEventListener("pointermove", move);
    };
  }, [moving]);

  return <canvas ref={ref} aria-hidden="true" className="pointer-events-none fixed inset-0 -z-10 h-full w-full" />;
});
