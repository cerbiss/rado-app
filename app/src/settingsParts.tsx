import type { ReactNode } from "react";
import { Select } from "./Select";

export function Toggle({ label, checked, onChange }: { label: string; checked: boolean; onChange: (on: boolean) => void }) {
  return (
    <label className="flex cursor-pointer items-center gap-3 rounded-xl bg-paper px-4 py-3">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} role="switch" className="switch" />
      <span>{label}</span>
    </label>
  );
}

export function Choice<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: [T, string][]; onChange: (value: T) => void }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl bg-paper px-4 py-2.5">
      <span>{label}</span>
      <Select label={label} value={value} options={options} onChange={onChange} />
    </div>
  );
}

export function Section({ icon, title, children }: { icon: ReactNode; title: string; children: ReactNode }) {
  return (
    <section className="space-y-2 rounded-3xl bg-surface p-5">
      <h2 className="display mb-3 flex items-center gap-2.5 text-xl">
        {icon}
        {title}
      </h2>
      {children}
    </section>
  );
}
