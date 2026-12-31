import { useEffect, useMemo, useRef } from "react";
import { api, errorText, humanBytes, nodeSummary, Snapshot } from "./api";
import { Combo, ComboOption, Switch } from "./ui";
import { ROUTING_PRESET_BLACKLIST, ROUTING_PRESET_BYPASS } from "./presets";
import { useT } from "./i18n";

export function StatusBar({
  snap,
  refresh,
  toast,
}: {
  snap: Snapshot;
  refresh: () => Promise<void>;
  toast: (kind: "ok" | "err" | "info", text: string) => void;
}) {
  const { t } = useT();
  const s = snap.settings;
  const isWindows = snap.platform === "windows";
  const supportsSysProxy = ["windows", "linux"].includes(snap.platform);
  const canTun = ["windows", "android", "linux"].includes(snap.platform);

  const lastProxyError = useRef("");
  useEffect(() => {
    if (snap.sys_proxy_error) {
      if (lastProxyError.current !== snap.sys_proxy_error) {
        lastProxyError.current = snap.sys_proxy_error;
        toast("err", snap.sys_proxy_error);
      }
    } else {
      lastProxyError.current = "";
    }
  }, [snap.sys_proxy_error]);

  const inboundLine = useMemo(() => {
    const ports = [s.listen_port, ...(s.http_port ? [s.http_port] : [])].join(",");
    return t("本地:[mixed:{ports}]", { ports });
  }, [s.listen_port, s.http_port, t]);

  const sysProxyOptions: ComboOption[] = [
    { value: "clear", label: t("清除系统代理") },
    { value: "set", label: t("自动配置系统代理") },
    { value: "nothing", label: t("不改变系统代理") },
    ...(supportsSysProxy ? [{ value: "pac", label: t("Pac 模式") }] : []),
  ];

  const routingOptions: ComboOption[] = snap.routing_items.map((r) => ({
    value: r.id,
    label: r.remarks,
  }));

  const selectedNode = snap.nodes.find((n) => n.id === snap.selected_id) ?? null;
  const runningDisplay = selectedNode ? nodeSummary(selectedNode) : t("配置项无效，请检查或重新选择");

  const latency = selectedNode ? snap.latency[selectedNode.id] : undefined;
  const testingSelected = selectedNode ? snap.testing.includes(selectedNode.id) : false;
  let runningInfo = "";
  if (testingSelected) runningInfo = t("测试中...");
  else if (latency && selectedNode) {
    runningInfo = latency.ok
      ? t("当前延迟: {ms} ms，{server}", { ms: latency.ms ?? 0, server: selectedNode.server })
      : t("测试失败: {err}", { err: latency.error ?? "" });
  }

  const changeSysProxy = async (mode: string) => {
    try {
      await api.setSysProxyMode(mode);
      await refresh();
    } catch (e) {
      toast("err", errorText(e));
      await refresh();
    }
  };

  const changeRouting = async (mode: string) => {
    if (mode === s.routing_mode) return;
    let rules = s.routing_rules.trim();
    if (mode === "blacklist") {
      if (!rules || rules === ROUTING_PRESET_BYPASS.trim()) rules = ROUTING_PRESET_BLACKLIST;
    } else if (mode === "bypass") {
      if (!rules || rules === ROUTING_PRESET_BLACKLIST.trim()) rules = ROUTING_PRESET_BYPASS;
    }
    try {
      await api.updateSettings({ ...s, routing_mode: mode, routing_rules: rules });
      if (snap.connected) {
        await api.connect(snap.selected_id ?? undefined);
      }
      await refresh();
    } catch (e) {
      toast("err", errorText(e));
      await refresh();
    }
  };

  const toggleTun = async (v: boolean) => {
    if (v && !canTun) {
      toast("info", t("当前平台不支持 TUN"));
      return;
    }
    try {
      await api.updateSettings({ ...s, tun_enabled: v });
      if (snap.connected) {
        await api.connect(snap.selected_id ?? undefined);
      }
      await refresh();
    } catch (e) {
      toast("err", errorText(e));
      await refresh();
    }
  };

  const testAvailability = async () => {
    if (!selectedNode) return;
    try {
      await api.testNodes([selectedNode.id]);
      await refresh();
    } catch (e) {
      toast("err", errorText(e));
    }
  };

  return (
    <div className="statusbar">
      <div className="sb-group">
        <div className="sb-line sb-primary">{inboundLine}</div>
        <div className="sb-line sb-secondary">{t("局域网:none")}</div>
      </div>
      <div className="sb-divider" />
      <div className="sb-inline">
        <span className="label">{t("启用 Tun")}</span>
        <Switch
          checked={s.tun_enabled}
          onChange={(v) => void toggleTun(v)}
          disabled={!canTun}
          title={canTun ? t("启用 Tun") : t("当前平台不支持 TUN")}
        />
      </div>
      <div className="sb-divider" />
      <div className="sb-inline">
        <Combo
          width={160}
          value={s.sys_proxy_mode}
          options={sysProxyOptions}
          onChange={(v) => void changeSysProxy(v)}
          disabled={!supportsSysProxy}
          title={supportsSysProxy ? t("系统代理") : t("系统代理（仅 Windows / Linux 桌面环境自动配置）")}
        />
        <Combo
          width={160}
          value={s.routing_mode}
          options={routingOptions}
          onChange={(v) => void changeRouting(v)}
          title={t("路由")}
        />
      </div>
      <div className="sb-divider" />
      <div className="sb-group grow">
        <div
          className="sb-line sb-primary clickable"
          onClick={() => void testAvailability()}
          title={runningDisplay}
        >
          <span className={`sb-dot ${snap.connected ? "on" : ""}`} />
          <span className="sb-ellipsis">{runningDisplay}</span>
        </div>
        <div className="sb-line sb-secondary" title={runningInfo}>
          {runningInfo}
        </div>
      </div>
      <div className="sb-speed">
        <div
          className="sb-line sb-primary"
          title={t("今日上传 {up} / 下载 {down}", {
            up: humanBytes(snap.traffic.today_up),
            down: humanBytes(snap.traffic.today_down),
          })}
        >
          proxy : {humanBytes(snap.traffic.proxy_speed_up)}/s↑ | {humanBytes(snap.traffic.proxy_speed_down)}/s↓
        </div>
        <div className="sb-line sb-secondary">
          direct : {humanBytes(snap.traffic.direct_speed_up)}/s↑ | {humanBytes(snap.traffic.direct_speed_down)}/s↓
        </div>
      </div>
    </div>
  );
}
