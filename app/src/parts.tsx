export function Mark({ size = 26 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <rect x="4" y="4" width="18" height="4.5" rx="2" fill="currentColor" />
      <rect x="0" y="11.5" width="32" height="9.5" rx="2.5" fill="#fff02a" />
      <rect x="4" y="14" width="23" height="4.5" rx="2" fill="currentColor" />
      <rect x="4" y="24" width="14" height="4.5" rx="2" fill="currentColor" />
    </svg>
  );
}

/** Cuts the middle of a long path, so the folder, file name and extension stay visible. */
export function Path({ value, className = "" }: { value: string; className?: string }) {
  const parent = value.lastIndexOf("\\", value.lastIndexOf("\\") - 1);
  const tail = parent > 0 ? value.length - parent : value.length;
  return (
    <span className={`flex min-w-0 select-text ${className}`} title={value}>
      <span className="truncate">{value.slice(0, value.length - tail)}</span>
      <span className="shrink-0 max-w-full truncate">{value.slice(value.length - tail)}</span>
    </span>
  );
}

export const fileName = (path: string) => path.slice(path.lastIndexOf("\\") + 1);
