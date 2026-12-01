// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

const PRESSABLE_SELECTOR = 'button, [role="button"], [role="menuitem"], [role="option"], [role="tab"], a[href], label.aster_switch, .aster_island_row_pressable, [data-ripple]';
const SWITCH_SELECTOR = "label.aster_switch";
const SWITCH_HALO_PX = 8;
const GROW_MS = 380;
const FADE_MS = 260;

interface ActiveRipple {
  layer: HTMLSpanElement;
  grow: Animation;
  released: boolean;
}

function is_disabled(host: HTMLElement): boolean {
  if (host instanceof HTMLButtonElement && host.disabled) return true;
  if (host.getAttribute("aria-disabled") === "true") return true;
  if (host.matches(SWITCH_SELECTOR) && host.querySelector("input:disabled")) return true;
  return false;
}

function find_host(target: EventTarget | null): HTMLElement | null {
  if (!(target instanceof Element)) return null;
  const host = target.closest<HTMLElement>(PRESSABLE_SELECTOR);
  if (!host || is_disabled(host) || host.closest("[data-no-ripple]")) return null;
  return host;
}

function spawn_ripple(host: HTMLElement, x: number | null, y: number | null): ActiveRipple | null {
  const rect = host.getBoundingClientRect();
  if (rect.width === 0 || rect.height === 0) return null;
  const style = getComputedStyle(host);
  const is_switch = host.matches(SWITCH_SELECTOR);
  const pad = is_switch ? SWITCH_HALO_PX : 0;
  const left = rect.left - pad;
  const top = rect.top - pad;
  const width = rect.width + pad * 2;
  const height = rect.height + pad * 2;
  const center_x = x === null ? width / 2 : x - left;
  const center_y = y === null ? height / 2 : y - top;
  const radius = Math.hypot(Math.max(center_x, width - center_x), Math.max(center_y, height - center_y));
  const layer = document.createElement("span");
  if (typeof layer.animate !== "function") return null;
  layer.className = "press_ripple";
  layer.setAttribute("aria-hidden", "true");
  layer.style.left = `${left}px`;
  layer.style.top = `${top}px`;
  layer.style.width = `${width}px`;
  layer.style.height = `${height}px`;
  layer.style.borderRadius = is_switch ? "9999px" : style.borderRadius;
  layer.style.color = style.color;
  document.body.appendChild(layer);
  const grow = layer.animate(
    [
      { clipPath: `circle(0px at ${center_x}px ${center_y}px)` },
      { clipPath: `circle(${radius}px at ${center_x}px ${center_y}px)` },
    ],
    { duration: GROW_MS, easing: "cubic-bezier(0.2, 0, 0, 1)", fill: "forwards" },
  );
  return { layer, grow, released: false };
}

function release_ripple(ripple: ActiveRipple): void {
  if (ripple.released) return;
  ripple.released = true;
  const fade_out = () => {
    const start_opacity = getComputedStyle(ripple.layer).opacity;
    const fade = ripple.layer.animate([{ opacity: start_opacity }, { opacity: "0" }], { duration: FADE_MS, easing: "linear", fill: "forwards" });
    fade.finished.then(() => ripple.layer.remove(), () => ripple.layer.remove());
  };
  ripple.grow.finished.then(fade_out, fade_out);
}

export function install_press_ripple(): () => void {
  const reduced_motion = window.matchMedia("(prefers-reduced-motion: reduce)");
  let active: ActiveRipple | null = null;

  const release_active = () => {
    if (active) release_ripple(active);
    active = null;
  };

  const on_pointer_down = (event: PointerEvent) => {
    if (reduced_motion.matches || !event.isPrimary || event.button !== 0) return;
    const host = find_host(event.target);
    if (!host) return;
    release_active();
    active = spawn_ripple(host, event.clientX, event.clientY);
  };

  const on_key_down = (event: KeyboardEvent) => {
    if (reduced_motion.matches || event.repeat || (event.key !== "Enter" && event.key !== " ")) return;
    const host = find_host(event.target);
    if (!host) return;
    const ripple = spawn_ripple(host, null, null);
    if (ripple) release_ripple(ripple);
  };

  const options: AddEventListenerOptions = { capture: true, passive: true };
  window.addEventListener("pointerdown", on_pointer_down, options);
  window.addEventListener("pointerup", release_active, options);
  window.addEventListener("pointercancel", release_active, options);
  window.addEventListener("blur", release_active);
  window.addEventListener("keydown", on_key_down, options);

  return () => {
    release_active();
    window.removeEventListener("pointerdown", on_pointer_down, options);
    window.removeEventListener("pointerup", release_active, options);
    window.removeEventListener("pointercancel", release_active, options);
    window.removeEventListener("blur", release_active);
    window.removeEventListener("keydown", on_key_down, options);
  };
}
