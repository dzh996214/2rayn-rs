const SYSTEM_NOTIFY_KEY = "v2rayn.notify.system";

export function loadSystemNotify(): boolean {
  try {
    return localStorage.getItem(SYSTEM_NOTIFY_KEY) !== "0";
  } catch {
    return true;
  }
}

export function saveSystemNotify(on: boolean): void {
  try {
    localStorage.setItem(SYSTEM_NOTIFY_KEY, on ? "1" : "0");
  } catch {
    /* ignore */
  }
}

let permissionAsked = false;

export function notifySystem(title: string, body: string): void {
  if (!loadSystemNotify()) return;
  if (typeof window === "undefined" || typeof Notification === "undefined") return;
  try {
    if (Notification.permission === "granted") {
      new Notification(title, { body });
    } else if (Notification.permission === "default" && !permissionAsked) {
      permissionAsked = true;
      void Notification.requestPermission().then((perm) => {
        if (perm === "granted") new Notification(title, { body });
      });
    }
  } catch {
    /* Notification API unavailable in this webview */
  }
}
