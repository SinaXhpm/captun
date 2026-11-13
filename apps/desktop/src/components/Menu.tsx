import { useEffect, useRef, useState, type ComponentType, type KeyboardEvent } from "react";
import type { LucideProps } from "lucide-react";

export interface MenuItem {
  label: string;
  onPick: () => void;
}

/**
 * A button that opens a short list of choices below it. Closes on a pick, a
 * click elsewhere or Escape; the arrow keys move between the choices.
 */
export function MenuButton({
  icon: Icon,
  label,
  text,
  title,
  items,
  align = "end",
}: {
  icon: ComponentType<LucideProps>;
  /** What the menu is for, read out by screen readers. */
  label: string;
  /** Words on the button; without them it is an icon button. */
  text?: string;
  title?: string;
  items: MenuItem[];
  /** Which edge of the button the list lines up with. */
  align?: "start" | "end";
}) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    box.current?.querySelector<HTMLButtonElement>('[role="menuitem"]')?.focus();
    const away = (e: MouseEvent) => {
      if (!box.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", away);
    return () => document.removeEventListener("mousedown", away);
  }, [open]);

  const keys = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape") {
      e.stopPropagation();
      setOpen(false);
      button.current?.focus();
      return;
    }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const choices = [...(box.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? [])];
    const at = choices.indexOf(document.activeElement as HTMLButtonElement);
    const next = e.key === "ArrowDown" ? (at + 1) % choices.length : (at - 1 + choices.length) % choices.length;
    choices[next]?.focus();
  };

  return (
    <div className="menu" ref={box} onKeyDown={open ? keys : undefined}>
      <button
        ref={button}
        type="button"
        className={text ? "button" : "icon-button"}
        aria-label={text ? undefined : label}
        title={title}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <Icon size={14} aria-hidden="true" />
        {text}
      </button>
      {open && (
        <div className={`menu-list menu-list-${align}`} role="menu" aria-label={label}>
          {items.map((item) => (
            <button
              key={item.label}
              type="button"
              role="menuitem"
              onClick={() => {
                setOpen(false);
                item.onPick();
              }}
            >
              {item.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
