import { api } from "./api";

let fallbackAsked = false;

function webNotify(title: string, body: string): void {
  if (typeof window === "undefined" || typeof Notification === "undefined") return;
  try {
    if (Notification.permission === "granted") {
      new Notification(title, { body });
    } else if (Notification.permission === "default" && !fallbackAsked) {
      fallbackAsked = true;
      void Notification.requestPermission().then((perm) => {
        if (perm === "granted") new Notification(title, { body });
      });
    }
  } catch {
    /* Notification API unavailable in this webview */
  }
}

/// Sends a system notification through the backend (tauri-plugin-notification),
/// which honours the `notifications_enabled` setting. Falls back to the Web
/// Notification API only when the backend command is unavailable.
export function notifySystem(title: string, body: string): void {
  api
    .notifyUser(title, body)
    .catch(() => webNotify(title, body));
}
