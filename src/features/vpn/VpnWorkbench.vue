<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useTemplateRef, watch } from "vue";
import { openUrl } from "@tauri-apps/plugin-opener";
import { api, type VpnConnection, type VpnDeskView, type VpnPortal, type VpnRuntimeStatus, type VpnWorkbench as Store } from "../../lib/tauri";
import { withNativeDialog } from "../../lib/native-dialog";

const clients = [
  { id: "atrust", label: "aTrust" },
  { id: "easy_connect", label: "EasyConnect" },
  { id: "open_vpn_connect", label: "OpenVPN Connect" },
  { id: "clash", label: "Clash" },
  { id: "tailscale", label: "Tailscale" },
] as const;
const icons = {
  shield: "M12 22s7-3 7-9V5l-7-3-7 3v8c0 6 7 9 7 9Z M9 12l2 2 4-4",
  web: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z M3 12h18 M12 3c5 5 5 13 0 18-5-5-5-13 0-18Z",
  app: "M5 4h14a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Z M12 17v4m-4 0h8",
  gear: "M12 2v3m0 14v3M2 12h3m14 0h3M5 5l2 2m10 10 2 2m0-14-2 2M7 17l-2 2 M19 12a7 7 0 1 1-14 0 7 7 0 1 1 14 0Z M14 12a2 2 0 1 1-4 0 2 2 0 0 1 4 0Z",
  arrow: "M5 12h14m-6-6 6 6-6 6",
  key: "M12 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z m-1 3 8 8m-2-2 2-2m-5-1 2-2",
  plus: "M12 5v14m-7-7h14",
  back: "M19 12H5m6-6-6 6 6 6",
};

const runtimeLabels: Record<VpnRuntimeStatus["state"], string> = {
  disconnected: "隧道未连接",
  connecting: "隧道连接中",
  connected: "隧道已连接",
  client_running: "客户端运行中",
  unknown: "状态未知",
  unavailable: "不可用",
};
const connectionActions = {
  connect: { label: "连接", pending: "正在连接…" },
  disconnect: { label: "断开隧道", pending: "正在断开…" },
  close: { label: "关闭客户端", pending: "正在关闭…" },
  delete: { label: "删除", pending: "正在删除…" },
};
type ConnectionAction = keyof typeof connectionActions;
const runtimeActions = ["connect", "disconnect", "close"] as const;
const runtimePollInterval = 3_000;

const view = ref<VpnDeskView | null>(null);
const loading = ref(true);
const selectedId = ref("");
const draft = ref<Store | null>(null);
const settingsTab = ref<"portals" | "connections">("portals");
const editPortalId = ref("");
const editConnectionId = ref("");
const query = ref("");
const busy = ref(false);
const saving = ref(false);
const error = ref("");
const message = ref("");
const saveNotice = ref("");
const portalNameInput = useTemplateRef<HTMLInputElement>("portalNameInput");
const portalList = useTemplateRef<HTMLDivElement>("portalList");
const connectionNameInput = useTemplateRef<HTMLInputElement>("connectionNameInput");
const connectionSection = useTemplateRef<HTMLElement>("connectionSection");
const addConnectionButton = useTemplateRef<HTMLButtonElement>("addConnectionButton");
const askAccount = ref(false);
const pending = ref<{ portal: VpnPortal; sessionId: number; accountId: string | null; message: string } | null>(null);
const cardAction = ref<{ id: string; action: ConnectionAction } | null>(null);
const cardFeedback = ref(new Map<string, { message: string; failed: boolean }>());
const runtimeStatuses = ref<Map<string, VpnRuntimeStatus> | null>(null);
const runtimeFailed = ref(false);
let settingsFromCard = false;
let disposed = false;
let runtimeTimer: ReturnType<typeof setTimeout> | undefined;
let runtimePolling = false;
let runtimeGeneration = 0;

const store = computed(() => view.value?.workbench);
const connectionCards = computed(() => (store.value?.connections ?? []).map((connection) => ({
  connection,
  status: runtimeStatuses.value?.get(connection.id),
  feedback: cardFeedback.value.get(connection.id),
  activeAction: cardAction.value?.id === connection.id ? cardAction.value.action : null,
})));
const usedConnectionIds = computed(() => new Set(store.value?.portals.map((item) => item.connection_id)));
const workbenchBusy = computed(() => busy.value || cardAction.value !== null);
const cardsBlocked = computed(() => workbenchBusy.value || !!pending.value || askAccount.value);
const canPollRuntime = computed(() => !!view.value?.windows && !!store.value?.connections.length
  && !workbenchBusy.value && !draft.value && !saving.value);
const accounts = computed(() => view.value?.accounts.filter((item) => item.alive) ?? []);
const accountMap = computed(() => new Map(accounts.value.map((item) => [item.id, item])));
const filteredAccounts = computed(() => {
  const q = query.value.trim().toLowerCase();
  return accounts.value.filter((item) => !q || `${item.title} ${item.account ?? ""}`.toLowerCase().includes(q));
});
const selected = computed(() => store.value?.portals.find((item) => item.id === selectedId.value));
const selectedConnection = computed(() => connectionFor(selected.value));
const selectableAccounts = computed(() => selected.value?.account_ids.flatMap((id) => {
  const account = accountMap.value.get(id);
  return account ? [account] : [];
}) ?? []);
const canChooseOther = computed(() => {
  const portal = selected.value;
  return !!portal && (selectableAccounts.value.length > 1 || (selectableAccounts.value.length === 1
    && !!portal.default_account_id && !portal.ask_each_time && !accountMap.value.has(portal.default_account_id)));
});
const editingPortal = computed(() => draft.value?.portals.find((item) => item.id === editPortalId.value));
const editingConnection = computed(() => draft.value?.connections.find((item) => item.id === editConnectionId.value));
const connectionInUse = computed(() => !!editingConnection.value && draft.value?.portals.some((item) => item.connection_id === editingConnection.value?.id));
const dirty = computed(() => draft.value !== null && JSON.stringify(draft.value) !== JSON.stringify(store.value));
const step = computed(() => message.value ? 3 : pending.value ? 1 : askAccount.value || busy.value ? 0 : -1);
const steps = computed(() => ["发起 VPN 连接", "确认 VPN 已连接", selected.value?.target_kind === "app" ? "手动打开本机应用" : "打开目标网页"]);

function clientLabel(client: VpnConnection["client"] | undefined) {
  return clients.find((item) => item.id === client)?.label ?? "未配置连接";
}
function connectionFor(portal?: VpnPortal) {
  return store.value?.connections.find((item) => item.id === portal?.connection_id);
}
function detected(client: VpnConnection["client"]) {
  return view.value?.clients.some((item) => item.client === client && item.installed) ?? false;
}
function detectedPath(client: VpnConnection["client"]) {
  return view.value?.clients.find((item) => item.client === client && item.installed)?.path ?? "";
}
function gatewayLabel(client: VpnConnection["client"]) {
  return client === "open_vpn_connect" ? "配置名称或 ID" : "网关备注";
}
function connectionNote(connection: VpnConnection) {
  if (connection.client === "open_vpn_connect") {
    return "使用默认路径安装的官方 OpenVPN Connect 时，填写已导入配置的准确名称或 ID 即可发起连接。留空或使用其他程序时，请在客户端手动连接并确认状态。";
  }
  if (connection.client === "tailscale") {
    return "Tailscale 沿用当前登录账号。所有 Tailscale 卡片共用本机隧道，连接或断开会影响整台电脑。网关备注仅供参考。";
  }
  return `网关备注仅供参考。请在 ${clientLabel(connection.client)} 客户端手动连接并确认状态。`;
}
function connectionProgramNote(connection: VpnConnection) {
  if (!view.value?.windows) return "此平台不启动 VPN 客户端。";
  if (connection.client === "tailscale") {
    return connection.program.trim() ? "将使用所选程序同目录下的 tailscale.exe。" : "将在默认安装目录查找官方 tailscale.exe。";
  }
  if (connection.program.trim()) return "将使用指定程序。";
  const path = detectedPath(connection.client);
  if (path) return `已检测到：${path}`;
  return "未在默认安装路径检测到客户端。可手动选择程序。";
}
const clientMissing = computed(() => {
  const connection = selectedConnection.value;
  return !!view.value?.windows && !!connection && connection.client !== "tailscale"
    && !connection.program.trim() && !detected(connection.client);
});
function accountTitle(id: string) {
  return accountMap.value.get(id)?.title ?? `已失效 · ${id.slice(0, 8)}`;
}
function accountSummary(portal: VpnPortal) {
  if (!portal.account_ids.length) return "客户端会话";
  if (!portal.ask_each_time && portal.default_account_id && !accountMap.value.has(portal.default_account_id)) return "默认账号失效";
  return portal.account_ids.length === 1 ? "1 个账号" : `${portal.account_ids.length} 个账号`;
}
function targetLabel(portal: VpnPortal) {
  if (portal.target_kind === "app") return portal.target;
  try { return new URL(portal.target).host || portal.target; } catch { return portal.target; }
}
function resetFeedback() {
  error.value = "";
  message.value = "";
  saveNotice.value = "";
  askAccount.value = false;
}
function syncSelection(preferred = selectedId.value) {
  const portals = store.value?.portals ?? [];
  selectedId.value = portals.find((item) => item.id === preferred)?.id ?? portals[0]?.id ?? "";
}
function clearRuntimeStatus() {
  runtimeStatuses.value = null;
  runtimeFailed.value = false;
}
async function pollRuntime() {
  if (disposed || !canPollRuntime.value || runtimePolling) return;
  const generation = runtimeGeneration;
  runtimePolling = true;
  try {
    const statuses = await api.vpnRuntimeStatus();
    if (disposed || generation !== runtimeGeneration) return;
    runtimeStatuses.value = new Map(statuses.map((status) => [status.connection_id, status]));
    runtimeFailed.value = false;
  } catch {
    if (disposed || generation !== runtimeGeneration) return;
    runtimeStatuses.value = null;
    runtimeFailed.value = true;
  } finally {
    runtimePolling = false;
    if (!disposed && canPollRuntime.value) {
      if (generation !== runtimeGeneration) void pollRuntime();
      else runtimeTimer = setTimeout(pollRuntime, runtimePollInterval);
    }
  }
}
watch(canPollRuntime, (enabled) => {
  // An in-flight response may predate a connection action or a settings change.
  runtimeGeneration++;
  clearTimeout(runtimeTimer);
  if (enabled) void pollRuntime();
}, { flush: "sync" });
function runtimeLabel(id: string) {
  if (!view.value?.windows) return runtimeLabels.unavailable;
  const status = runtimeStatuses.value?.get(id);
  if (status) return runtimeLabels[status.state];
  return runtimeStatuses.value || runtimeFailed.value ? runtimeLabels.unknown : "等待读取状态";
}
function cardActionEnabled(id: string, action: ConnectionAction) {
  if (cardsBlocked.value) return false;
  if (action === "delete") return !usedConnectionIds.value.has(id);
  if (!view.value?.windows) return false;
  const status = runtimeStatuses.value?.get(id);
  if (action === "disconnect") return status?.can_disconnect === true;
  if (action === "close") return status?.can_close === true;
  return !status || status.state === "disconnected" || status.state === "unknown";
}
async function runCardAction(connection: VpnConnection, action: ConnectionAction) {
  if (!view.value || !cardActionEnabled(connection.id, action)) return;
  if (action === "delete" && !window.confirm(`删除 VPN 连接「${connection.label}」？`)) return;

  const id = connection.id;
  cardAction.value = { id, action };
  cardFeedback.value.delete(id);
  if (action !== "delete") clearRuntimeStatus();
  try {
    switch (action) {
      case "connect": {
        const result = await api.vpnConnect(id);
        cardFeedback.value.set(id, {
          message: result.message || (result.started ? "已发起连接，请确认隧道状态。" : "无法发起连接。"),
          failed: !result.started,
        });
        break;
      }
      case "disconnect":
        await api.vpnDisconnect(id);
        cardFeedback.value.set(id, { message: "已执行断开隧道命令。", failed: false });
        break;
      case "close":
        await api.vpnCloseClient(id);
        cardFeedback.value.set(id, { message: "已关闭客户端进程。", failed: false });
        break;
      case "delete":
        view.value.workbench = await api.vpnSave({
          connections: view.value.workbench.connections.filter((item) => item.id !== id),
          portals: view.value.workbench.portals,
        });
        runtimeStatuses.value?.delete(id);
        saveNotice.value = `已删除连接「${connection.label}」。`;
        break;
    }
  } catch (err) {
    cardFeedback.value.set(id, { message: `${connectionActions[action].label}失败：${String(err)}`, failed: true });
  } finally {
    cardAction.value = null;
  }
  if (action === "delete" && !store.value?.connections.some((item) => item.id === id)) {
    await nextTick();
    addConnectionButton.value?.focus();
  }
}
async function load() {
  loading.value = true;
  resetFeedback();
  try {
    const loaded = await api.vpnGet();
    if (disposed) return;
    view.value = loaded;
    syncSelection();
  } catch (err) {
    error.value = String(err);
  } finally {
    loading.value = false;
  }
}
onMounted(load);
onBeforeUnmount(() => {
  disposed = true;
  clearTimeout(runtimeTimer);
  if (pending.value) void api.vpnCancel(pending.value.sessionId).catch(() => {});
});

async function abandonPending() {
  const current = pending.value;
  if (!current) return;
  await api.vpnCancel(current.sessionId);
  pending.value = null;
}
async function selectPortal(id: string) {
  if (id === selectedId.value || workbenchBusy.value) return;
  busy.value = true;
  try {
    await abandonPending();
    selectedId.value = id;
    resetFeedback();
  } catch (err) {
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}
async function openSettings(connection?: VpnConnection | "add") {
  if (!view.value || workbenchBusy.value || (connection && cardsBlocked.value)) return;
  busy.value = true;
  try {
    await abandonPending();
    if (disposed) return;
    resetFeedback();
    draft.value = JSON.parse(JSON.stringify(view.value.workbench));
    settingsFromCard = !!connection;
    editPortalId.value = selectedId.value;
    editConnectionId.value = selectedConnection.value?.id ?? draft.value?.connections[0]?.id ?? "";
    query.value = "";
    settingsTab.value = connection || (!store.value?.portals.length && !store.value?.connections.length) ? "connections" : "portals";
    if (connection === "add") addConnection();
    else if (connection) editConnectionId.value = connection.id;
    if (connection) {
      await nextTick();
      connectionNameInput.value?.focus();
    }
  } catch (err) {
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}
function closeSettings() {
  const returnToCard = settingsFromCard;
  const id = editConnectionId.value;
  settingsFromCard = false;
  draft.value = null;
  resetFeedback();
  if (returnToCard) {
    void nextTick(() => {
      const button = connectionSection.value?.querySelector<HTMLButtonElement>(`[data-connection-id="${CSS.escape(id)}"]`);
      (button ?? addConnectionButton.value)?.focus();
    });
  }
}
function editPortal(id: string) {
  editPortalId.value = id;
  query.value = "";
}
function addConnection() {
  if (!draft.value) return;
  const id = crypto.randomUUID();
  draft.value.connections.push({ id, client: "atrust", label: "", gateway: "", program: "" });
  editConnectionId.value = id;
}
async function addPortal() {
  if (!draft.value) return;
  const id = crypto.randomUUID();
  draft.value.portals.push({
    id, name: "", target_kind: "url", target: "", connection_id: draft.value.connections[0]?.id ?? "",
    account_ids: [], default_account_id: null, ask_each_time: false, auto_submit: false,
  });
  editPortal(id);
  await nextTick();
  portalNameInput.value?.focus();
}
function removePortal() {
  if (!draft.value) return;
  draft.value.portals = draft.value.portals.filter((item) => item.id !== editPortalId.value);
  editPortal(draft.value.portals[0]?.id ?? "");
}
function removeConnection() {
  if (!draft.value || connectionInUse.value) return;
  draft.value.connections = draft.value.connections.filter((item) => item.id !== editConnectionId.value);
  editConnectionId.value = draft.value.connections[0]?.id ?? "";
}
function toggleAccount(portal: VpnPortal, id: string) {
  if (portal.account_ids.includes(id)) {
    portal.account_ids = portal.account_ids.filter((item) => item !== id);
    if (portal.default_account_id === id) portal.default_account_id = null;
  } else if (accountMap.value.has(id)) {
    portal.account_ids.push(id);
  }
}
function validWebTarget(target: string) {
  if (!target.startsWith("https://")) return false;
  try {
    const url = new URL(target);
    return !!url.hostname && !url.username && !url.password;
  } catch { return false; }
}
async function save() {
  if (!view.value || !draft.value || saving.value) return;
  resetFeedback();
  const missingName = draft.value.connections.find((item) => !item.label.trim());
  if (missingName) {
    settingsTab.value = "connections";
    editConnectionId.value = missingName.id;
    error.value = "请填写连接名称。";
    return;
  }
  for (const item of draft.value.portals) {
    const missingConnection = !draft.value.connections.some((conn) => conn.id === item.connection_id);
    const invalid = !item.name.trim() ? "请填写入口名称。" : missingConnection ? "请为入口选择一条连接。"
      : item.target_kind === "url" ? (validWebTarget(item.target.trim()) ? "" : "请输入完整的 HTTPS 地址，不要在地址中填写账号或密码。")
      : (!item.target.trim() ? "请填写应用名称。" : "");
    if (invalid) {
      settingsTab.value = "portals";
      editPortal(item.id);
      error.value = invalid;
      return;
    }
  }
  saving.value = true;
  try {
    const workbench = await api.vpnSave({
      connections: draft.value.connections,
      portals: draft.value.portals.map((item) => ({ ...item, auto_submit: false })),
    });
    view.value.workbench = workbench;
    clearRuntimeStatus();
    cardFeedback.value.clear();
    syncSelection(editPortalId.value);
    const returnToCard = settingsFromCard;
    closeSettings();
    saveNotice.value = "VPN 设置已保存。";
    if (!returnToCard) {
      await nextTick();
      portalList.value?.querySelector<HTMLButtonElement>('[aria-pressed="true"]')?.focus();
    }
  } catch (err) {
    error.value = `保存 VPN 设置失败：${String(err)}`;
  } finally {
    saving.value = false;
  }
}

async function pickProgram(connection: VpnConnection) {
  try {
    const picked = await withNativeDialog(async () => {
      const { open } = await import("@tauri-apps/plugin-dialog");
      return open({
        multiple: false,
        title: "选择 VPN 客户端程序",
        filters: [{ name: "程序", extensions: ["exe"] }],
      });
    });
    if (typeof picked === "string") connection.program = picked;
  } catch (err) {
    error.value = `打开文件选择框失败：${String(err)}`;
  }
}
async function startConnection(portal: VpnPortal, accountId: string | null) {
  clearRuntimeStatus();
  cardFeedback.value.delete(portal.connection_id);
  const started = await api.vpnConnect(portal.connection_id);
  if (disposed || !started.started) {
    await api.vpnCancel(started.session_id);
    if (!disposed) error.value = started.message;
    return;
  }
  pending.value = { portal, sessionId: started.session_id, accountId, message: started.message };
}
async function openPortal(explicitSwitch = false) {
  const portal = selected.value;
  if (!portal || !view.value?.windows || workbenchBusy.value || pending.value || askAccount.value) return;
  resetFeedback();
  busy.value = true;
  try {
    const plan = await api.vpnPlan(portal.id, false, explicitSwitch);
    if (disposed) return;
    if (plan === "DefaultUnavailable") {
      error.value = "默认账号已失效。请选择其他账号，或在入口设置中更改默认账号。";
    } else if (plan === "Ask") {
      askAccount.value = true;
    } else if (plan === "NoAccount") {
      await startConnection(portal, null);
    } else {
      const match = plan.match(/^UseAccount\("([^"]+)"\)$/);
      if (!match) throw new Error("无法准备访问，请重试。");
      await startConnection(portal, match[1]);
    }
  } catch (err) {
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}
async function connectAs(id: string) {
  const portal = selected.value;
  if (!portal || workbenchBusy.value || !askAccount.value || !selectableAccounts.value.some((item) => item.id === id)) return;
  resetFeedback();
  busy.value = true;
  try { await startConnection(portal, id); } catch (err) { error.value = String(err); } finally { busy.value = false; }
}
async function finish() {
  const current = pending.value;
  if (!current || workbenchBusy.value) return;
  busy.value = true;
  error.value = "";
  try {
    await api.vpnFinishOpen(current.sessionId);
    if (disposed) return;
    if (current.portal.target_kind === "url") await openUrl(current.portal.target);
    pending.value = null;
    message.value = current.portal.target_kind === "url" ? "已请求浏览器打开目标网页。" : "请手动打开本机应用。";
  } catch (err) {
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}
async function cancel() {
  if (workbenchBusy.value) return;
  busy.value = true;
  try {
    await abandonPending();
    resetFeedback();
  } catch (err) {
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div class="vpn-page">
    <div class="vpn-content">
      <header class="vpn-header">
        <div>
          <div class="vpn-eyebrow">SEALBOX / ACCESS</div>
          <h1>VPN <span>{{ draft ? '入口设置' : '访问工作台' }}</span></h1>
          <p>{{ draft ? '管理连接和访问入口，并绑定密码库里的 VPN 账号。' : '管理已保存的 VPN 连接，或通过访问入口打开网站和应用。' }}</p>
        </div>
        <button v-if="draft" class="btn vpn-button" type="button" :disabled="saving" @click="closeSettings">
          <svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.back" /></svg>{{ dirty ? '放弃修改并返回' : '返回访问' }}
        </button>
        <button v-else class="btn vpn-button" type="button" :disabled="!view || workbenchBusy" @click="openSettings()">
          <svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.gear" /></svg>入口设置
        </button>
      </header>

      <div v-if="loading" class="vpn-panel vpn-empty" role="status">正在读取 VPN 设置…</div>
      <div v-else-if="!view" class="vpn-panel vpn-empty">
        <h2>无法读取 VPN 设置</h2><p v-if="error" role="alert">{{ error }}</p>
        <button class="btn vpn-button" type="button" @click="load">重试</button>
      </div>

      <template v-else-if="draft">
        <div class="vpn-settings-toolbar">
          <div class="vpn-settings-bar">
            <div class="vpn-tabs" aria-label="设置分类">
              <button type="button" :aria-pressed="settingsTab === 'portals'" :disabled="saving" @click="settingsTab = 'portals'">访问入口 <span>{{ draft.portals.length }}</span></button>
              <button type="button" :aria-pressed="settingsTab === 'connections'" :disabled="saving" @click="settingsTab = 'connections'">VPN 连接 <span>{{ draft.connections.length }}</span></button>
            </div>
            <button class="btn primary vpn-button" type="button" :disabled="saving || !dirty" @click="save">{{ saving ? '正在保存…' : '保存并返回' }}</button>
          </div>
          <p v-if="error" class="vpn-notice vpn-warning" role="alert">{{ error }}</p>
        </div>
        <fieldset class="vpn-editor" :disabled="saving">
          <div class="vpn-grid vpn-grid-settings">
            <section v-if="settingsTab === 'portals'" class="vpn-panel" aria-label="访问入口列表">
              <header class="vpn-panel-head"><h2>访问入口</h2><button class="btn vpn-button" type="button" @click="addPortal"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.plus" /></svg>添加入口</button></header>
              <div v-if="draft.portals.length" class="vpn-list">
                <button v-for="item in draft.portals" :key="item.id" type="button" class="vpn-row" :aria-pressed="editPortalId === item.id" @click="editPortal(item.id)">
                  <span class="vpn-tile"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons[item.target_kind === 'url' ? 'web' : 'app']" /></svg></span>
                  <span class="vpn-row-text"><strong>{{ item.name || '新入口' }}</strong><small>{{ item.target || '尚未填写目标' }}</small></span>
                </button>
              </div>
              <p v-else class="vpn-list-empty">还没有访问入口。</p>
            </section>
            <section v-else class="vpn-panel" aria-label="VPN 连接列表">
              <header class="vpn-panel-head"><h2>VPN 连接</h2><button class="btn vpn-button" type="button" @click="addConnection"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.plus" /></svg>添加连接</button></header>
              <div v-if="draft.connections.length" class="vpn-list">
                <button v-for="item in draft.connections" :key="item.id" type="button" class="vpn-row" :aria-pressed="editConnectionId === item.id" @click="editConnectionId = item.id">
                  <span class="vpn-tile"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.shield" /></svg></span>
                  <span class="vpn-row-text"><strong>{{ item.label || '新连接' }}</strong><small>{{ clientLabel(item.client) }}</small></span>
                </button>
              </div>
              <p v-else class="vpn-list-empty">添加连接后，就能在访问入口中选用它。</p>
            </section>

            <section v-if="settingsTab === 'portals' && editingPortal" class="vpn-panel">
              <header class="vpn-panel-head"><h2>编辑入口</h2><button class="btn danger vpn-button" type="button" @click="removePortal">移除入口</button></header>
              <div class="vpn-form">
                <label class="vpn-field">入口名称<input ref="portalNameInput" v-model="editingPortal.name" placeholder="例如：公司 ERP" /></label>
                <div class="vpn-form-row">
                  <label class="vpn-field">目标类型<select v-model="editingPortal.target_kind"><option value="url">网页</option><option value="app">本机应用</option></select></label>
                  <label class="vpn-field">{{ editingPortal.target_kind === 'url' ? '目标网址' : '应用名称' }}<input v-model="editingPortal.target" :placeholder="editingPortal.target_kind === 'url' ? 'https://erp.example.com' : '例如：远程桌面'" /></label>
                </div>
                <label class="vpn-field">VPN 连接<select v-model="editingPortal.connection_id"><option value="">请选择连接</option><option v-for="item in draft.connections" :key="item.id" :value="item.id">{{ item.label || '新连接' }} · {{ clientLabel(item.client) }}</option></select></label>
                <p v-if="!draft.connections.length" class="vpn-muted">还没有连接。<button class="vpn-link" type="button" @click="settingsTab = 'connections'">去添加</button></p>
                <div class="vpn-account-editor">
                  <h3>绑定 VPN 账号 <span class="vpn-pill">已选 {{ editingPortal.account_ids.length }}</span></h3>
                  <p class="vpn-muted">从密码库选择一个或多个账号。这里只保存绑定，不会自动输入密码。</p>
                  <template v-if="accounts.length">
                    <input v-model="query" type="search" aria-label="搜索 VPN 账号" placeholder="搜索标题或账号" />
                    <div v-if="filteredAccounts.length" class="vpn-account-list">
                      <label v-for="account in filteredAccounts" :key="account.id" class="vpn-check-row">
                        <input type="checkbox" :checked="editingPortal.account_ids.includes(account.id)" @change="toggleAccount(editingPortal, account.id)" />
                        <span><strong>{{ account.title }}</strong><small v-if="account.account">{{ account.account }}</small></span>
                      </label>
                    </div>
                    <p v-else class="vpn-muted">没有匹配的 VPN 账号。</p>
                  </template>
                  <p v-else class="vpn-notice">还没有 VPN 账号。请先在密码库里新建「VPN」条目，或不绑定账号，直接在客户端登录。</p>
                  <div v-for="id in editingPortal.account_ids.filter((id) => !accountMap.has(id))" :key="id" class="vpn-invalid">
                    <span>{{ accountTitle(id) }}</span><button class="vpn-link" type="button" @click="toggleAccount(editingPortal, id)">移除</button>
                  </div>
                  <div v-if="editingPortal.account_ids.length" class="vpn-account-options">
                    <label class="vpn-field">默认账号<select v-model="editingPortal.default_account_id" :disabled="editingPortal.ask_each_time"><option :value="null">不指定</option><option v-for="id in editingPortal.account_ids" :key="id" :value="id" :disabled="!accountMap.has(id)">{{ accountTitle(id) }}</option></select></label>
                    <label class="vpn-toggle"><input v-model="editingPortal.ask_each_time" type="checkbox" /> 多个账号时每次询问</label>
                  </div>
                </div>
              </div>
            </section>
            <section v-else-if="settingsTab === 'connections' && editingConnection" class="vpn-panel">
              <header class="vpn-panel-head"><h2>编辑连接</h2><button class="btn danger vpn-button" type="button" :disabled="connectionInUse" @click="removeConnection">移除连接</button></header>
              <div class="vpn-form">
                <label class="vpn-field">连接名称<input ref="connectionNameInput" v-model="editingConnection.label" placeholder="例如：办公 VPN" /></label>
                <label class="vpn-field">VPN 客户端<select v-model="editingConnection.client"><option v-for="client in clients" :key="client.id" :value="client.id">{{ client.label }}</option></select></label>
                <label class="vpn-field">{{ gatewayLabel(editingConnection.client) }}（可选）
                  <input v-model="editingConnection.gateway" :placeholder="editingConnection.client === 'open_vpn_connect' ? '已导入配置的准确名称或 ID' : '网关地址或配置名，仅供参考'" aria-describedby="vpn-gateway-note" spellcheck="false" />
                </label>
                <p id="vpn-gateway-note" class="vpn-notice">{{ connectionNote(editingConnection) }}</p>
                <label class="vpn-field">客户端程序（可选）
                  <span class="vpn-path">
                    <input v-model="editingConnection.program" placeholder="留空则自动检测" aria-describedby="vpn-program-note" spellcheck="false" />
                    <button class="btn vpn-button" type="button" @click="pickProgram(editingConnection)">浏览</button>
                    <button v-if="editingConnection.program.trim()" class="btn vpn-button" type="button" @click="editingConnection.program = ''">清除</button>
                  </span>
                </label>
                <p id="vpn-program-note" class="vpn-notice">{{ connectionProgramNote(editingConnection) }}</p>
                <p v-if="connectionInUse" class="vpn-muted">该连接正在被入口使用，请先调整入口绑定。</p>
              </div>
            </section>
            <section v-else class="vpn-panel vpn-empty">
              <h2>{{ settingsTab === 'portals' ? '配置访问入口' : '配置 VPN 连接' }}</h2>
              <p>{{ settingsTab === 'portals' ? '设置要访问的目标、VPN 连接和绑定账号。' : '选择客户端。多个访问入口可以共用一条连接。' }}</p>
              <button class="btn primary vpn-button" type="button" @click="settingsTab === 'portals' ? addPortal() : addConnection()">{{ settingsTab === 'portals' ? '添加入口' : '添加连接' }}</button>
            </section>
          </div>
        </fieldset>
      </template>

      <template v-else>
        <p v-if="!view.windows" class="vpn-notice">此平台可以管理 VPN 设置，暂不支持唤起客户端。</p>
        <p v-if="saveNotice" class="vpn-notice vpn-success" role="status">{{ saveNotice }}</p>
        <section ref="connectionSection" class="vpn-connections" aria-labelledby="vpn-connections-heading">
          <header class="vpn-connections-head">
            <h2 id="vpn-connections-heading">VPN 连接</h2>
            <button ref="addConnectionButton" class="btn vpn-button" type="button" :disabled="cardsBlocked" @click="openSettings('add')">
              <svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.plus" /></svg>添加连接
            </button>
          </header>
          <p v-if="!connectionCards.length" class="vpn-panel vpn-list-empty">还没有保存的连接。</p>
          <template v-else>
            <p v-if="view.windows" class="vpn-muted vpn-card-help">支持官方接口时可断开隧道。关闭客户端仅结束 Sealbox 管理的进程，隧道状态仍需确认。</p>
            <p v-if="pending || askAccount" class="vpn-notice">完成或取消下方的访问流程后，即可操作连接。</p>
            <p v-if="runtimeFailed" class="vpn-notice vpn-warning" role="status">暂时无法读取连接状态，将自动重试。</p>
            <div class="vpn-connection-grid">
              <article v-for="{ connection, status, feedback, activeAction } in connectionCards" :key="connection.id" class="vpn-panel vpn-connection-card" :aria-label="connection.label">
                <header class="vpn-connection-head">
                  <span class="vpn-tile"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.shield" /></svg></span>
                  <h3>{{ connection.label }}</h3>
                  <span class="vpn-pill" :class="{ 'vpn-success': status?.state === 'connected', 'vpn-pill-accent': status?.state === 'client_running' || status?.state === 'connecting' }">{{ runtimeLabel(connection.id) }}</span>
                </header>
                <dl class="vpn-connection-fields">
                  <dt>客户端</dt><dd>{{ clientLabel(connection.client) }}</dd>
                  <dt>{{ gatewayLabel(connection.client) }}</dt><dd>{{ connection.gateway || '未设置' }}</dd>
                  <dt>连接方式</dt><dd>{{ connection.client === 'tailscale' ? '沿用当前登录，本机共用' : connection.client === 'open_vpn_connect' ? '按客户端提示操作' : '在客户端手动确认' }}</dd>
                  <dt>访问入口</dt><dd>{{ usedConnectionIds.has(connection.id) ? '已绑定' : '未绑定' }}</dd>
                </dl>
                <p v-if="status?.message" class="vpn-muted vpn-connection-message">{{ status.message }}</p>
                <p v-else-if="runtimeStatuses && !status" class="vpn-muted vpn-connection-message">暂未返回此连接的状态。</p>
                <p v-if="feedback" class="vpn-notice" :class="feedback.failed ? 'vpn-warning' : 'vpn-success'" :role="feedback.failed ? 'alert' : 'status'">{{ feedback.message }}</p>
                <footer class="vpn-connection-actions">
                  <div class="vpn-actions">
                    <button class="btn vpn-button" type="button" :data-connection-id="connection.id" :disabled="cardsBlocked" @click="openSettings(connection)">编辑</button>
                    <button class="btn danger vpn-button" type="button" :disabled="!cardActionEnabled(connection.id, 'delete')" :title="usedConnectionIds.has(connection.id) ? '请先调整使用此连接的入口绑定' : undefined" @click="runCardAction(connection, 'delete')">{{ activeAction === 'delete' ? connectionActions.delete.pending : connectionActions.delete.label }}</button>
                  </div>
                  <div v-if="view.windows" class="vpn-actions">
                    <button v-for="action in runtimeActions" :key="action" class="btn vpn-button" :class="{ primary: action !== 'close' && cardActionEnabled(connection.id, action) }" type="button" :disabled="!cardActionEnabled(connection.id, action)" @click="runCardAction(connection, action)">{{ activeAction === action ? connectionActions[action].pending : connectionActions[action].label }}</button>
                  </div>
                </footer>
              </article>
            </div>
          </template>
        </section>
        <div class="vpn-grid">
          <section class="vpn-panel" aria-label="访问入口">
            <header class="vpn-panel-head"><h2>访问入口</h2><span class="vpn-muted">{{ view.workbench.portals.length }} 个入口</span></header>
            <div v-if="view.workbench.portals.length" ref="portalList" class="vpn-list">
              <button v-for="portal in view.workbench.portals" :key="portal.id" type="button" class="vpn-row" :aria-pressed="portal.id === selectedId" :disabled="workbenchBusy" @click="selectPortal(portal.id)">
                <span class="vpn-tile" :class="{ 'vpn-tile-app': portal.target_kind === 'app' }"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons[portal.target_kind === 'url' ? 'web' : 'app']" /></svg></span>
                <span class="vpn-row-text"><strong>{{ portal.name }}</strong><small>{{ clientLabel(connectionFor(portal)?.client) }} · {{ targetLabel(portal) }}</small></span>
                <span class="vpn-pill vpn-row-status" :class="{ 'vpn-pill-warn': accountSummary(portal) === '默认账号失效' }">{{ accountSummary(portal) }}</span>
              </button>
            </div>
            <p v-else class="vpn-list-empty">还没有访问入口。添加一条连接和入口后，就可以从这里发起访问。</p>
            <footer class="vpn-panel-foot"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.shield" /></svg>账号保存在密码库，密码不会传给客户端。</footer>
          </section>

          <section v-if="selected" class="vpn-panel" aria-label="访问详情">
            <header class="vpn-panel-head"><h2>访问详情</h2><span class="vpn-pill">{{ clientLabel(selectedConnection?.client) }}</span></header>
            <div class="vpn-detail">
              <div class="vpn-detail-head">
                <span class="vpn-tile" :class="{ 'vpn-tile-app': selected.target_kind === 'app' }"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons[selected.target_kind === 'url' ? 'web' : 'app']" /></svg></span>
                <div class="vpn-row-text"><h3>{{ selected.name }}</h3><small :title="selected.target">{{ selected.target }}</small></div>
                <button class="btn primary vpn-button" type="button" :disabled="workbenchBusy || !!pending || askAccount || !view.windows" @click="openPortal()">{{ message ? '再次访问' : '访问' }}<svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.arrow" /></svg></button>
              </div>
              <div class="vpn-binding">
                <svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.key" /></svg>
                <div class="vpn-row-text">
                  <strong>{{ pending?.accountId ? accountTitle(pending.accountId) : selected.account_ids.length ? '已绑定 VPN 账号' : '未绑定 VPN 账号' }}</strong>
                  <small>{{ pending?.accountId ? '本次选择仅供登录时参考' : !selected.ask_each_time && selected.default_account_id ? `默认账号 · ${accountTitle(selected.default_account_id)}` : selected.account_ids.length > 1 ? `${selected.account_ids.length} 个账号 · 访问时选择` : selected.account_ids.length === 1 ? accountTitle(selected.account_ids[0]) : '使用客户端自己的登录设置' }}</small>
                </div>
              </div>
              <p v-if="error" class="vpn-notice vpn-warning" role="alert">{{ error }}</p>
              <div v-if="askAccount" class="vpn-notice vpn-choices">
                <strong>选择本次登录的参考账号</strong>
                <button v-for="account in selectableAccounts" :key="account.id" class="btn vpn-button vpn-account-choice" type="button" :disabled="busy" @click="connectAs(account.id)">{{ account.title }}<small v-if="account.account">{{ account.account }}</small></button>
              </div>
              <div v-else-if="pending" class="vpn-notice" role="status">
                {{ pending.message || '请确认 VPN 已连接，再继续访问。' }}
              </div>
              <div v-else-if="message" class="vpn-notice vpn-success" role="status">{{ message }}</div>
              <div v-else-if="busy" class="vpn-notice" role="status">正在准备 VPN 连接…</div>
              <div v-else class="vpn-notice" :class="{ 'vpn-warning': clientMissing }"><strong>{{ clientMissing ? '未找到客户端' : '等待访问' }}</strong><p>{{ clientMissing ? '默认安装路径里没有这个程序。打开入口设置，在对应连接里指定客户端程序。' : '确认 VPN 已连接后，即可继续访问目标。' }}</p></div>
              <ol class="vpn-steps">
                <li v-for="(label, index) in steps" :key="label" :class="{ 'vpn-step-done': index < step && !(index === 2 && selected.target_kind === 'app'), 'vpn-step-active': index === step || (step === 3 && index === 2 && selected.target_kind === 'app') }">
                  <span>{{ index < step && !(index === 2 && selected.target_kind === 'app') ? '✓' : index + 1 }}</span>{{ label }}
                </li>
              </ol>
              <div v-if="pending || askAccount || (canChooseOther && view.windows)" class="vpn-actions">
                <button v-if="pending" class="btn primary vpn-button" type="button" :disabled="workbenchBusy" @click="finish">{{ selected.target_kind === 'app' ? '确认已连接' : '已连接，打开网页' }}</button>
                <button v-if="pending || askAccount" class="btn vpn-button" type="button" :disabled="workbenchBusy" @click="cancel">取消</button>
                <button v-else class="btn vpn-button" type="button" :disabled="workbenchBusy" @click="openPortal(true)">选择其他账号</button>
              </div>
            </div>
          </section>
          <section v-else class="vpn-panel vpn-empty">
            <span class="vpn-tile"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.shield" /></svg></span>
            <h2>还没有访问入口</h2><p>先添加 VPN 连接，再配置要访问的网站或应用。</p>
            <button class="btn primary vpn-button" type="button" :disabled="workbenchBusy" @click="openSettings()">配置第一个入口</button>
          </section>
        </div>
      </template>
    </div>
  </div>
</template>

<style scoped>
.vpn-page { flex: 1; min-width: 0; overflow: auto; padding: 28px 30px; color: var(--text); container-type: inline-size; }
.vpn-content { max-width: 1080px; margin: 0 auto; }
.vpn-header, .vpn-panel-head, .vpn-detail-head, .vpn-settings-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.vpn-header { margin-bottom: 20px; }
.vpn-header h1, .vpn-panel h2, .vpn-panel h3, .vpn-page p { margin: 0; }
.vpn-header h1 { font-size: 26px; line-height: 1.25; letter-spacing: -.03em; }
.vpn-header h1 span { margin-left: 6px; color: var(--muted); font-size: 13px; font-weight: 500; letter-spacing: 0; }
.vpn-header p, .vpn-muted, .vpn-empty p, .vpn-list-empty, .vpn-panel-foot { color: #697180; }
.vpn-header p { margin-top: 6px; line-height: 1.55; }
.vpn-eyebrow { margin-bottom: 4px; color: #697180; font-size: 10px; font-weight: 700; letter-spacing: .12em; }
.vpn-grid { display: grid; grid-template-columns: minmax(0, 1.12fr) minmax(0, 1fr); gap: 14px; align-items: start; }
.vpn-grid-settings { grid-template-columns: minmax(0, .8fr) minmax(0, 1.2fr); }
.vpn-connections { display: grid; gap: 9px; margin-bottom: 18px; }
.vpn-connections-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.vpn-connections-head h2 { margin: 0; font-size: 16px; }
.vpn-card-help { font-size: 12px; line-height: 1.55; }
.vpn-connection-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 315px), 1fr)); gap: 10px; }
.vpn-connection-card { display: flex; flex-direction: column; gap: 9px; padding: 12px; }
.vpn-connection-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.vpn-connection-head h3 { flex: 1; min-width: 0; overflow-wrap: anywhere; }
.vpn-connection-fields { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 4px 10px; margin: 0; font-size: 12px; }
.vpn-connection-fields dt { color: var(--muted); }
.vpn-connection-fields dd { margin: 0; text-align: right; overflow-wrap: anywhere; }
.vpn-connection-message { font-size: 12px; line-height: 1.45; overflow-wrap: anywhere; }
.vpn-connection-actions { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 7px; margin-top: auto; padding-top: 9px; border-top: 1px solid var(--line); }
.vpn-panel { min-width: 0; border: 1px solid var(--line); border-radius: 12px; background: var(--surface); }
.vpn-panel-head { min-height: 47px; padding: 10px 14px; border-bottom: 1px solid var(--line); }
.vpn-panel h2 { font-size: 14px; }
.vpn-panel h3 { font-size: 15px; }
.vpn-panel-foot { display: flex; align-items: center; gap: 6px; padding: 10px 14px; border-top: 1px solid var(--line); font-size: 11px; }
.vpn-list { display: grid; gap: 3px; padding: 5px; }
.vpn-list-empty { padding: 16px 14px; line-height: 1.55; }
.vpn-row { display: flex; align-items: center; gap: 10px; min-width: 0; min-height: 55px; width: 100%; padding: 7px 9px; text-align: left; background: transparent; border: 1px solid transparent; border-radius: 8px; }
.vpn-row:hover:not(:disabled) { background: var(--bg); }
.vpn-row[aria-pressed="true"], .vpn-row[aria-pressed="true"]:hover { background: #f0efff; border-color: #dedbff; }
.vpn-row:disabled { cursor: default; }
.vpn-row-text { flex: 1; min-width: 0; }
.vpn-row-text :is(strong, h3, small) { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.vpn-row-text small, .vpn-account-choice small, .vpn-check-row small { margin-top: 3px; color: #697180; font-size: 11px; }
.vpn-tile { flex: none; display: grid; place-items: center; width: 34px; height: 34px; border-radius: 9px; background: #eeecff; color: #5149c9; }
.vpn-tile-app { background: #e2f6f1; color: #136b64; }
.vpn-icon { width: 17px; height: 17px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.65; stroke-linecap: round; stroke-linejoin: round; }
.vpn-button { display: inline-flex; align-items: center; justify-content: center; gap: 6px; flex: none; min-height: 32px; padding: 5px 10px; white-space: nowrap; }
.vpn-button .vpn-icon, .vpn-panel-foot .vpn-icon { width: 14px; height: 14px; }
.vpn-pill { flex: none; padding: 3px 7px; border-radius: 6px; background: var(--bg); color: #626b78; font-size: 11px; white-space: nowrap; }
.vpn-pill-accent { color: #5149c9; background: #eeecff; }
.vpn-pill-warn { color: #80510b; background: #fff3d9; }
.vpn-detail, .vpn-form { display: grid; gap: 11px; padding: 14px; }
.vpn-detail-head { justify-content: start; }
.vpn-binding { display: flex; align-items: center; gap: 8px; padding: 8px; border: 1px solid var(--line); border-radius: 8px; }
.vpn-binding .vpn-icon { color: var(--brand); }
.vpn-notice { padding: 9px 11px; border-radius: 8px; background: var(--bg); color: #555e6d; font-size: 12px; line-height: 1.55; overflow-wrap: anywhere; }
.vpn-notice p { margin-top: 2px; }
.vpn-content > .vpn-notice { margin-bottom: 12px; }
.vpn-warning { background: #fff3d9; color: #80510b; }
.vpn-success { background: #e8f7ee; color: #176743; }
.vpn-choices { display: grid; gap: 6px; }
.vpn-account-choice { justify-content: space-between; white-space: normal; overflow-wrap: anywhere; }
.vpn-account-choice small { margin: 0; }
.vpn-steps { list-style: none; margin: 0; padding: 0; }
.vpn-steps li { position: relative; display: flex; align-items: center; gap: 8px; min-height: 25px; color: #697180; font-size: 12px; }
.vpn-steps li:not(:last-child)::after { content: ''; position: absolute; top: 20px; left: 7px; height: 10px; border-left: 1px solid var(--line); }
.vpn-steps li span { z-index: 1; display: grid; place-items: center; width: 16px; height: 16px; border: 1px solid var(--line); border-radius: 50%; background: var(--surface); font-size: 10px; }
.vpn-steps .vpn-step-active, .vpn-steps .vpn-step-done { color: var(--text); }
.vpn-step-active span { color: #5149c9; background: #eeecff !important; }
.vpn-step-done span { color: #176743; background: #e8f7ee !important; }
.vpn-actions, .vpn-tabs { display: flex; gap: 7px; flex-wrap: wrap; }
.vpn-empty { display: grid; justify-items: start; gap: 8px; padding: 18px; }
.vpn-settings-toolbar {
  position: sticky;
  top: 0;
  z-index: 2;
  display: grid;
  gap: 8px;
  margin-bottom: 12px;
  padding: 8px 0;
  background: var(--bg);
}
.vpn-field input { scroll-margin-top: 112px; }
.vpn-tabs button { border: 1px solid var(--line); border-radius: 8px; background: var(--surface); padding: 6px 10px; }
.vpn-tabs button[aria-pressed="true"] { background: #eeecff; border-color: #dedbff; color: #5149c9; }
.vpn-tabs span { margin-left: 3px; font-size: 11px; }
.vpn-editor { min-width: 0; margin: 0; padding: 0; border: 0; }
.vpn-path { display: flex; gap: 7px; min-width: 0; }
.vpn-path input { flex: 1; }
.vpn-form-row, .vpn-account-options { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 2fr); gap: 9px; align-items: end; }
.vpn-account-options { grid-template-columns: minmax(0, 1fr) auto; align-items: center; }
.vpn-field { display: grid; gap: 5px; font-weight: 550; }
.vpn-form :is(input:not([type="checkbox"]), select) { width: 100%; min-width: 0; min-height: 34px; border: 1px solid var(--line); border-radius: 7px; background: var(--surface); padding: 5px 8px; font-weight: 400; }
.vpn-account-editor { display: grid; gap: 8px; margin-top: 3px; padding-top: 11px; border-top: 1px solid var(--line); }
.vpn-account-editor h3 { display: flex; align-items: center; gap: 6px; font-size: 13px; }
.vpn-account-list { max-height: 190px; overflow: auto; border: 1px solid var(--line); border-radius: 7px; }
.vpn-check-row { display: flex; align-items: center; gap: 8px; padding: 7px 9px; overflow-wrap: anywhere; }
.vpn-check-row + .vpn-check-row { border-top: 1px solid var(--line); }
.vpn-check-row:hover { background: var(--bg); }
.vpn-check-row small { display: block; }
.vpn-toggle { display: flex; align-items: center; gap: 5px; }
.vpn-form input[type="checkbox"] { accent-color: var(--brand); }
.vpn-invalid { display: flex; align-items: center; justify-content: space-between; color: #80510b; }
.vpn-link { border: 0; background: transparent; color: var(--brand); }
.vpn-page :is(button, input, select):focus-visible { outline: 2px solid var(--brand); outline-offset: 2px; }
@container (max-width: 620px) { .vpn-grid { grid-template-columns: minmax(0, 1fr); } }
@container (max-width: 380px) {
  .vpn-header, .vpn-settings-bar { align-items: start; flex-wrap: wrap; }
  .vpn-account-options, .vpn-form-row { grid-template-columns: minmax(0, 1fr); }
  .vpn-row-status { display: none; }
}
</style>
