import { ReactNode, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ICONS } from "./icons";
import { t } from "./i18n";

export function fontScale(): number {
  const raw = getComputedStyle(document.documentElement).getPropertyValue("--font-size");
  const px = parseFloat(raw);
  return Number.isFinite(px) && px > 0 ? px / 12 : 1;
}

export function Icon({
  name,
  size,
  className,
  style,
}: {
  name: string;
  size?: number;
  className?: string;
  style?: React.CSSProperties;
}) {
  const d = ICONS[name];
  if (!d) return null;
  const viewBox = name.startsWith("building_") ? "0 0 1024 1024" : "0 0 24 24";
  const merged = size
    ? { width: `calc(${size} * var(--u))`, height: `calc(${size} * var(--u))`, ...style }
    : style;
  return (
    <svg
      className={`icon ${className ?? ""}`}
      viewBox={viewBox}
      style={merged}
      aria-hidden="true"
      focusable="false"
    >
      <path d={d} fill="currentColor" />
    </svg>
  );
}

export function Switch({
  checked,
  onChange,
  disabled,
  title,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
  title?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      title={title}
      disabled={disabled}
      className={`switch ${checked ? "on" : ""}`}
      onClick={() => !disabled && onChange(!checked)}
    />
  );
}

export interface ComboOption {
  value: string;
  label: string;
}

export function Combo({
  value,
  options,
  onChange,
  width,
  disabled,
  title,
  placeholder,
}: {
  value: string;
  options: ComboOption[];
  onChange: (v: string) => void;
  width?: number | string;
  disabled?: boolean;
  title?: string;
  placeholder?: string;
}) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ left: number; top: number; width: number } | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const current = options.find((o) => o.value === value);

  useLayoutEffect(() => {
    if (!open || !ref.current) return;
    const r = ref.current.getBoundingClientRect();
    const scale = fontScale();
    const w = Math.max(r.width, 120 * scale);
    let left = r.left;
    if (left + w > window.innerWidth - 8) left = window.innerWidth - 8 - w;
    let top = r.bottom + 2;
    const estHeight = Math.min(60 * (window.innerHeight / 100), options.length * 26 * scale + 8);
    if (top + estHeight > window.innerHeight - 8) top = Math.max(8, r.top - estHeight - 2);
    setPos({ left, top, width: w });
  }, [open, options.length]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && ref.current.contains(e.target as Node)) return;
      const pop = document.querySelector(".combo-pop");
      if (pop && pop.contains(e.target as Node)) return;
      setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("mousedown", onDown, true);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onDown, true);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <>
      <div
        ref={ref}
        className={`combo ${open ? "open" : ""} ${disabled ? "disabled" : ""}`}
        style={width ? { width: typeof width === "number" ? `calc(${width} * var(--u))` : width } : undefined}
        title={title}
        tabIndex={disabled ? -1 : 0}
        onClick={() => !disabled && setOpen((v) => !v)}
        onKeyDown={(e) => {
          if (disabled) return;
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            setOpen((v) => !v);
          }
        }}
      >
        <span className="combo-value">{current ? current.label : placeholder ?? ""}</span>
        <span className="combo-arrow">
          <Icon name="ChevronDown" size={12} />
        </span>
      </div>
      {open && pos && (
        <div
          className="combo-pop"
          style={{ left: pos.left, top: pos.top, minWidth: pos.width }}
          onMouseDown={(e) => e.stopPropagation()}
        >
          {options.map((o) => (
            <div
              key={o.value}
              className={`combo-option ${o.value === value ? "active" : ""}`}
              onClick={() => {
                setOpen(false);
                if (o.value !== value) onChange(o.value);
              }}
            >
              <span className="combo-value">{o.label}</span>
              {o.value === value && (
                <span className="menu-check">
                  <Icon name="Tick" size={12} />
                </span>
              )}
            </div>
          ))}
        </div>
      )}
    </>
  );
}

export interface MenuItemDef {
  key: string;
  label?: string;
  icon?: string;
  shortcut?: string;
  disabled?: boolean;
  checked?: boolean;
  danger?: boolean;
  separator?: boolean;
  onClick?: () => void;
  submenu?: MenuItemDef[];
  title?: string;
}

export function MenuList({
  items,
  onClose,
  style,
  onHoverSub,
}: {
  items: MenuItemDef[];
  onClose: () => void;
  style?: React.CSSProperties;
  onHoverSub?: (key: string | null) => void;
}) {
  const [openSub, setOpenSub] = useState<string | null>(null);
  const [subPos, setSubPos] = useState<{ left: number; top: number } | null>(null);
  const rowRefs = useRef<Record<string, HTMLDivElement | null>>({});

  useEffect(() => {
    if (!openSub) return;
    const el = rowRefs.current[openSub];
    if (!el) return;
    const r = el.getBoundingClientRect();
    const sub = items.find((i) => i.key === openSub)?.submenu ?? [];
    const scale = fontScale();
    const estHeight = sub.reduce((s, i) => s + (i.separator ? 8 : 26) * scale, 8 * scale);
    const subWidth = 190 * scale;
    let left = r.right - 2;
    if (left + subWidth > window.innerWidth - 8) left = Math.max(8, r.left - subWidth + 2);
    let top = r.top - 4;
    if (top + estHeight > window.innerHeight - 8) top = Math.max(8, window.innerHeight - 8 - estHeight);
    setSubPos({ left, top });
  }, [openSub, items]);

  return (
    <>
      <div className="menu-pop" style={style} onMouseDown={(e) => e.stopPropagation()}>
        {items.map((item) => {
          if (item.separator) return <div key={item.key} className="menu-sep" />;
          const hasSub = !!item.submenu && item.submenu.length > 0;
          return (
            <div
              key={item.key}
              ref={(el) => {
                rowRefs.current[item.key] = el;
              }}
              title={item.title}
              className={`menu-row ${item.disabled ? "disabled" : ""} ${item.danger ? "danger" : ""} ${openSub === item.key ? "open" : ""}`}
              onMouseEnter={() => {
                if (item.disabled) {
                  setOpenSub(null);
                  onHoverSub?.(null);
                  return;
                }
                if (hasSub) {
                  setOpenSub(item.key);
                  onHoverSub?.(item.key);
                } else {
                  setOpenSub(null);
                  onHoverSub?.(null);
                }
              }}
              onClick={(e) => {
                e.stopPropagation();
                if (item.disabled) return;
                if (hasSub) {
                  setOpenSub(item.key);
                  return;
                }
                onClose();
                item.onClick?.();
              }}
            >
              {item.checked !== undefined ? (
                <span className="menu-check">{item.checked && <Icon name="Tick" size={12} />}</span>
              ) : (
                item.icon && (
                  <span className="menu-icon">
                    <Icon name={item.icon} size={13} />
                  </span>
                )
              )}
              <span className="menu-label">{item.label}</span>
              {item.shortcut && <span className="shortcut">{item.shortcut}</span>}
              {hasSub && (
                <span className="sub-arrow">
                  <Icon name="ChevronRight" size={12} />
                </span>
              )}
            </div>
          );
        })}
      </div>
      {openSub && subPos && (
        <MenuList
          items={items.find((i) => i.key === openSub)?.submenu ?? []}
          onClose={onClose}
          style={{ position: "fixed", left: subPos.left, top: subPos.top, zIndex: 1600 }}
        />
      )}
    </>
  );
}

export function PopupMenu({
  x,
  y,
  items,
  onClose,
}: {
  x: number;
  y: number;
  items: MenuItemDef[];
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);

  useLayoutEffect(() => {
    const el = ref.current?.firstElementChild as HTMLElement | null;
    const w = el?.offsetWidth ?? 220;
    const h = el?.offsetHeight ?? 240;
    let left = x;
    let top = y;
    if (left + w > window.innerWidth - 8) left = Math.max(8, window.innerWidth - 8 - w);
    if (top + h > window.innerHeight - 8) top = Math.max(8, window.innerHeight - 8 - h);
    setPos({ left, top });
  }, [x, y, items]);

  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      if (ref.current && ref.current.contains(e.target as Node)) return;
      onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("mousedown", onDown, true);
    window.addEventListener("keydown", onKey);
    window.addEventListener("blur", onClose);
    return () => {
      window.removeEventListener("mousedown", onDown, true);
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("blur", onClose);
    };
  }, [onClose]);

  return (
    <div ref={ref}>
      <MenuList
        items={items}
        onClose={onClose}
        style={{ position: "fixed", left: pos?.left ?? x, top: pos?.top ?? y, visibility: pos ? "visible" : "hidden" }}
      />
    </div>
  );
}

export function Dialog({
  title,
  width,
  onClose,
  children,
  footer,
  className,
}: {
  title: string;
  width?: number | string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  className?: string;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div
      className="overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`dialog ${className ?? ""}`}
        style={{ width: typeof width === "number" ? `calc(${width} * var(--u))` : width ?? "calc(560 * var(--u))" }}
      >
        <div className="dialog-titlebar">
          <span className="dialog-title">{title}</span>
          <button type="button" className="icon-btn" onClick={onClose} title={t("关闭")}>
            <Icon name="Close" size={16} />
          </button>
        </div>
        <div className="dialog-body">{children}</div>
        {footer && <div className="dialog-footer">{footer}</div>}
      </div>
    </div>
  );
}
