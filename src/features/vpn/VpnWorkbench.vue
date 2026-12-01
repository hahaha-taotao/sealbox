<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useTemplateRef, watch } from "vue";
import { api, type VpnConnection, type VpnDeskView, type VpnRuntimeStatus, type VpnWorkbench as Store } from "../../lib/tauri";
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
  disconnected: "未连接",
  connecting: "连接中",
  connected: "已连接",
  client_running: "客户端运行中",
  unknown: "状态未知",
  unavailable: "不可用",
};
const connectionActions = {
  connect: { label: "连接", pending: "正在连接…" },
  disconnect: { label: "断开", pending: "正在断开…" },
  close: { label: "关闭客户端", pending: "正在关闭…" },
  delete: { label: "删除", pending: "正在删除…" },
};
type ConnectionAction = keyof typeof connectionActions;
const runtimeActions = ["connect", "disconnect", "close"] as const;
const runtimePollInterval = 3_000;

const view = ref<VpnDeskView | null>(null);
const loading = ref(true);
const draft = ref<Store | null>(null);
const editConnectionId = ref("");
const query = ref("");
const saving = ref(false);
const error = ref("");
const saveNotice = ref("");
const connectionNameInput = useTemplateRef<HTMLInputElement>("connectionNameInput");
const connectionSection = useTemplateRef<HTMLElement>("connectionSection");
const addConnectionButton = useTemplateRef<HTMLButtonElement>("addConnectionButton");
const askAccount = ref(false);
const askConnection = ref<VpnConnection | null>(null);
const cardAction = ref<{ id: string; action: ConnectionAction } | null>(null);
const cardFeedback = ref(new Map<string, { message: string; failed: boolean }>());
const runtimeStatuses = ref<Map<string, VpnRuntimeStatus> | null>(null);
const runtimeFailed = ref(false);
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
const workbenchBusy = computed(() => cardAction.value !== null || saving.value);
const cardsBlocked = computed(() => workbenchBusy.value || askAccount.value);
const canPollRuntime = computed(() => !!view.value?.windows && !!store.value?.connections.length
  && !workbenchBusy.value && !draft.value && !saving.value);
const accounts = computed(() => view.value?.accounts.filter((item) => item.alive) ?? []);
const accountMap = computed(() => new Map(accounts.value.map((item) => [item.id, item])));
const filteredAccounts = computed(() => {
  const q = query.value.trim().toLowerCase();
  return accounts.value.filter((item) => !q || `${item.title} ${item.account ?? ""}`.toLowerCase().includes(q));
});
const editingConnection = computed(() => draft.value?.connections.find((item) => item.id === editConnectionId.value));
const dirty = computed(() => draft.value !== null && JSON.stringify(draft.value) !== JSON.stringify({
  connections: store.value?.connections ?? [],
  portals: [],
}));

function clientLabel(client: VpnConnection["client"] | undefined) {
  return clients.find((item) => item.id === client)?.label ?? "未配置连接";
}
function detectedPath(client: VpnConnection["client"]) {
  return view.value?.clients.find((item) => item.client === client && item.installed)?.path ?? "";
}
function gatewayLabel(client: VpnConnection["client"]) {
  return client === "open_vpn_connect" ? "配置名称或 ID" : "地址 / 网关";
}
function accountTitleForConnection(connection: VpnConnection) {
  if (!connection.account_ids?.length) return "未绑定账号";
  if (!connection.ask_each_time && connection.default_account_id && !accountMap.value.has(connection.default_account_id)) {
    return "默认账号失效";
  }
  if (connection.account_ids.length === 1) {
    const account = accountMap.value.get(connection.account_ids[0]);
    return account ? `${account.title}${account.account ? ` · ${account.account}` : ""}` : accountTitle(connection.account_ids[0]);
  }
  if (!connection.ask_each_time && connection.default_account_id) {
    return `默认 · ${accountTitle(connection.default_account_id)}`;
  }
  return `${connection.account_ids.length} 个账号`;
}
function canUseVault(client?: VpnConnection["client"]) {
  return client === "atrust" || client === "easy_connect";
}
function connectionNote(connection: VpnConnection) {
  if (connection.client === "open_vpn_connect") {
    return "填写已导入配置的准确名称或 ID。";
  }
  if (connection.client === "tailscale") {
    return "Tailscale 沿用当前登录；多张卡片共用本机隧道。";
  }
  if (canUseVault(connection.client)) {
    return "填写 HTTPS 网关。确认官方客户端的网关和登录表单后，才会填写并提交一次；无法确认时请手动登录。";
  }
  return "填写 VPN 地址或网关，并在客户端确认连接。";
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
function accountTitle(id: string) {
  return accountMap.value.get(id)?.title ?? `已失效 · ${id.slice(0, 8)}`;
}
function resetFeedback() {
  error.value = "";
  saveNotice.value = "";
  askAccount.value = false;
  askConnection.value = null;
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
  if (action === "delete") return true;
  if (!view.value?.windows) return false;
  const status = runtimeStatuses.value?.get(id);
  if (action === "disconnect") return status?.can_disconnect === true;
  if (action === "close") return status?.can_close === true;
  const client = store.value?.connections.find((item) => item.id === id)?.client;
  return !status || status.state === "disconnected" || status.state === "unknown" ||
    (status.state === "client_running" && canUseVault(client));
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
        const ids = canUseVault(connection.client) ? connection.account_ids : [];
        const alive = ids.filter((id) => accountMap.value.has(id));
        const defaultId = connection.default_account_id;
        const picked = ids.length === 1
          ? (alive[0] ?? null)
          : !connection.ask_each_time && defaultId && alive.includes(defaultId) ? defaultId : null;
        if (!picked && alive.length > 0) {
          askConnection.value = connection;
          askAccount.value = true;
          cardAction.value = null;
          return;
        }
        const result = await api.vpnConnect(id, picked);
        cardFeedback.value.set(id, {
          message: result.message || (result.started ? "已发起连接。" : "无法发起连接。"),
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
async function connectWithAccount(connection: VpnConnection | null, accountId: string | null) {
  if (!connection) return;
  askAccount.value = false;
  askConnection.value = null;
  const id = connection.id;
  cardAction.value = { id, action: "connect" };
  cardFeedback.value.delete(id);
  clearRuntimeStatus();
  try {
    const result = await api.vpnConnect(id, accountId);
    cardFeedback.value.set(id, {
      message: result.message || (result.started ? "已发起连接。" : "无法发起连接。"),
      failed: !result.started,
    });
  } catch (err) {
    cardFeedback.value.set(id, { message: `连接失败：${String(err)}`, failed: true });
  } finally {
    cardAction.value = null;
  }
}
async function load() {
  loading.value = true;
  resetFeedback();
  try {
    const loaded = await api.vpnGet();
    if (disposed) return;
    // 兼容旧连接：补齐账号绑定字段
    loaded.workbench.connections = loaded.workbench.connections.map((item) => ({
      ...item,
      account_ids: item.account_ids ?? [],
      default_account_id: item.default_account_id ?? null,
      ask_each_time: item.ask_each_time ?? false,
      program: item.program ?? "",
    }));
    view.value = loaded;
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
});


async function openSettings(connection?: VpnConnection | "add") {
  if (!view.value || workbenchBusy.value || (connection && cardsBlocked.value)) return;
  resetFeedback();
  draft.value = JSON.parse(JSON.stringify({
    connections: view.value.workbench.connections,
    portals: [],
  }));
  query.value = "";
  if (connection === "add") addConnection();
  else if (connection) editConnectionId.value = connection.id;
  else editConnectionId.value = draft.value?.connections[0]?.id ?? "";
  if (connection) {
    await nextTick();
    connectionNameInput.value?.focus();
  }
}
function closeSettings() {
  const id = editConnectionId.value;
  draft.value = null;
  resetFeedback();
  void nextTick(() => {
    const button = connectionSection.value?.querySelector<HTMLButtonElement>(`[data-connection-id="${CSS.escape(id)}"]`);
    (button ?? addConnectionButton.value)?.focus();
  });
}
function addConnection() {
  if (!draft.value) return;
  const id = crypto.randomUUID();
  draft.value.connections.push({
    id,
    client: "easy_connect",
    label: "",
    gateway: "",
    program: "",
    account_ids: [],
    default_account_id: null,
    ask_each_time: false,
  });
  editConnectionId.value = id;
}
function removeConnection() {
  if (!draft.value) return;
  draft.value.connections = draft.value.connections.filter((item) => item.id !== editConnectionId.value);
  editConnectionId.value = draft.value.connections[0]?.id ?? "";
}
function toggleAccount(connection: VpnConnection, id: string) {
  if (!connection.account_ids) connection.account_ids = [];
  if (connection.account_ids.includes(id)) {
    connection.account_ids = connection.account_ids.filter((item) => item !== id);
    if (connection.default_account_id === id) connection.default_account_id = null;
  } else if (accountMap.value.has(id)) {
    connection.account_ids.push(id);
  }
}
async function save() {
  if (!view.value || !draft.value || saving.value) return;
  resetFeedback();
  const missingName = draft.value.connections.find((item) => !item.label.trim());
  if (missingName) {
    editConnectionId.value = missingName.id;
    error.value = "请填写连接名称。";
    return;
  }
  for (const item of draft.value.connections) {
    if (!item.account_ids) item.account_ids = [];
    if (item.default_account_id && !item.account_ids.includes(item.default_account_id)) {
      editConnectionId.value = item.id;
      error.value = "默认账号必须在已绑定列表中。";
      return;
    }
  }
  saving.value = true;
  try {
    const workbench = await api.vpnSave({
      connections: draft.value.connections,
      portals: [],
    });
    view.value.workbench = workbench;
    clearRuntimeStatus();
    cardFeedback.value.clear();
    closeSettings();
    saveNotice.value = "VPN 设置已保存。";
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
</script>

<template>
  <div class="vpn-page">
    <div class="vpn-content">
      <header class="vpn-header">
        <div>
          <div class="vpn-eyebrow">SEALBOX / VPN</div>
          <h1>VPN <span>{{ draft ? '连接设置' : '连接管理' }}</span></h1>
          <p>{{ draft ? '配置客户端、地址，并绑定密码库里的 VPN 账号。' : '管理已保存的 VPN 连接，一键连接或断开。' }}</p>
        </div>
        <button v-if="draft" class="btn vpn-button" type="button" :disabled="saving" @click="closeSettings">
          <svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.back" /></svg>{{ dirty ? '放弃修改并返回' : '返回' }}
        </button>
        <button v-else class="btn vpn-button" type="button" :disabled="!view || workbenchBusy" @click="openSettings()">
          <svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.gear" /></svg>连接设置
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
            <strong>VPN 连接 <span class="vpn-muted">{{ draft.connections.length }}</span></strong>
            <div class="vpn-actions">
              <button class="btn vpn-button" type="button" :disabled="saving" @click="addConnection">
                <svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.plus" /></svg>添加连接
              </button>
              <button class="btn primary vpn-button" type="button" :disabled="saving || !dirty" @click="save">{{ saving ? '正在保存…' : '保存并返回' }}</button>
            </div>
          </div>
          <p v-if="error" class="vpn-notice vpn-warning" role="alert">{{ error }}</p>
        </div>
        <fieldset class="vpn-editor" :disabled="saving">
          <div class="vpn-grid vpn-grid-settings">
            <section class="vpn-panel" aria-label="VPN 连接列表">
              <div v-if="draft.connections.length" class="vpn-list">
                <button v-for="item in draft.connections" :key="item.id" type="button" class="vpn-row" :aria-pressed="editConnectionId === item.id" @click="editConnectionId = item.id">
                  <span class="vpn-tile"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.shield" /></svg></span>
                  <span class="vpn-row-text"><strong>{{ item.label || '新连接' }}</strong><small>{{ clientLabel(item.client) }}</small></span>
                </button>
              </div>
              <p v-else class="vpn-list-empty">还没有连接。</p>
            </section>

            <section v-if="editingConnection" class="vpn-panel">
              <header class="vpn-panel-head"><h2>编辑连接</h2><button class="btn danger vpn-button" type="button" @click="removeConnection">移除连接</button></header>
              <div class="vpn-form">
                <label class="vpn-field">连接名称<input ref="connectionNameInput" v-model="editingConnection.label" placeholder="例如：徐矿集团VPN" /></label>
                <label class="vpn-field">VPN 客户端<select v-model="editingConnection.client"><option v-for="client in clients" :key="client.id" :value="client.id">{{ client.label }}</option></select></label>
                <label class="vpn-field">{{ gatewayLabel(editingConnection.client) }}
                  <input v-model="editingConnection.gateway" :placeholder="editingConnection.client === 'open_vpn_connect' ? '已导入配置的准确名称或 ID' : '例如：vpn.xkjt.com'" spellcheck="false" />
                </label>
                <p class="vpn-muted">{{ connectionNote(editingConnection) }}</p>
                <label class="vpn-field">客户端程序（可选）
                  <span class="vpn-path">
                    <input v-model="editingConnection.program" placeholder="留空则自动检测" spellcheck="false" />
                    <button class="btn vpn-button" type="button" @click="pickProgram(editingConnection)">浏览</button>
                    <button v-if="editingConnection.program.trim()" class="btn vpn-button" type="button" @click="editingConnection.program = ''">清除</button>
                  </span>
                </label>
                <p class="vpn-muted">{{ connectionProgramNote(editingConnection) }}</p>
                <div class="vpn-account-editor">
                  <h3>绑定 VPN 账号 <span class="vpn-pill">已选 {{ editingConnection.account_ids.length }}</span></h3>
                  <p class="vpn-muted">{{ canUseVault(editingConnection.client) ? '仅在确认网关和登录表单后使用所选账号。密码不会写入 VPN 设置。' : '此客户端的认证在客户端内完成，不使用这里的密码库账号。' }}</p>
                  <template v-if="accounts.length">
                    <input v-model="query" type="search" aria-label="搜索 VPN 账号" placeholder="搜索标题或账号" />
                    <div v-if="filteredAccounts.length" class="vpn-account-list">
                      <label v-for="account in filteredAccounts" :key="account.id" class="vpn-check-row">
                        <input type="checkbox" :checked="editingConnection.account_ids.includes(account.id)" @change="toggleAccount(editingConnection, account.id)" />
                        <span><strong>{{ account.title }}</strong><small v-if="account.account">{{ account.account }}</small></span>
                      </label>
                    </div>
                    <p v-else class="vpn-muted">没有匹配的 VPN 账号。</p>
                  </template>
                  <p v-else class="vpn-notice">还没有 VPN 账号。请先在密码库新建「VPN」条目。</p>
                  <div v-for="id in editingConnection.account_ids.filter((id) => !accountMap.has(id))" :key="id" class="vpn-invalid">
                    <span>{{ accountTitle(id) }}</span><button class="vpn-link" type="button" @click="toggleAccount(editingConnection, id)">移除</button>
                  </div>
                  <div v-if="editingConnection.account_ids.length" class="vpn-account-options">
                    <label class="vpn-field">默认账号<select v-model="editingConnection.default_account_id" :disabled="editingConnection.ask_each_time"><option :value="null">不指定</option><option v-for="id in editingConnection.account_ids" :key="id" :value="id" :disabled="!accountMap.has(id)">{{ accountTitle(id) }}</option></select></label>
                    <label class="vpn-toggle"><input v-model="editingConnection.ask_each_time" type="checkbox" :disabled="editingConnection.account_ids.length <= 1" /> 多个账号时每次询问</label>
                  </div>
                </div>
              </div>
            </section>
            <section v-else class="vpn-panel vpn-empty">
              <h2>配置 VPN 连接</h2>
              <p>选择客户端、填写地址，并绑定密码库账号。</p>
              <button class="btn primary vpn-button" type="button" @click="addConnection">添加连接</button>
            </section>
          </div>
        </fieldset>
      </template>

      <template v-else>
        <p v-if="!view.windows" class="vpn-notice">此平台可以管理 VPN 设置，暂不支持唤起客户端。</p>
        <p v-if="saveNotice" class="vpn-notice vpn-success" role="status">{{ saveNotice }}</p>
        <div v-if="askAccount && askConnection" class="vpn-notice vpn-choices" role="dialog" aria-label="选择账号">
          <strong>选择「{{ askConnection.label }}」本次登录账号</strong>
          <button
            v-for="id in askConnection.account_ids.filter((item) => accountMap.has(item))"
            :key="id"
            class="btn vpn-button vpn-account-choice"
            type="button"
            :disabled="workbenchBusy"
            @click="connectWithAccount(askConnection, id)"
          >
            {{ accountTitle(id) }}<small v-if="accountMap.get(id)?.account">{{ accountMap.get(id)?.account }}</small>
          </button>
          <button class="btn vpn-button" type="button" :disabled="workbenchBusy" @click="connectWithAccount(askConnection, null)">手动登录</button>
          <button class="btn vpn-button" type="button" :disabled="workbenchBusy" @click="askAccount = false; askConnection = null">取消</button>
        </div>
        <section ref="connectionSection" class="vpn-connections" aria-labelledby="vpn-connections-heading">
          <header class="vpn-connections-head">
            <h2 id="vpn-connections-heading">VPN 连接</h2>
            <button ref="addConnectionButton" class="btn vpn-button" type="button" :disabled="cardsBlocked" @click="openSettings('add')">
              <svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.plus" /></svg>添加连接
            </button>
          </header>
          <p v-if="!connectionCards.length" class="vpn-panel vpn-list-empty">还没有保存的连接。添加一条后即可从这里连接。</p>
          <template v-else>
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
                  <dt>账号</dt><dd>{{ accountTitleForConnection(connection) }}</dd>
                </dl>
                <p v-if="status?.message" class="vpn-muted vpn-connection-message">{{ status.message }}</p>
                <p v-if="feedback" class="vpn-notice" :class="feedback.failed ? 'vpn-warning' : 'vpn-success'" :role="feedback.failed ? 'alert' : 'status'">{{ feedback.message }}</p>
                <footer class="vpn-connection-actions">
                  <div class="vpn-actions">
                    <button class="btn vpn-button" type="button" :data-connection-id="connection.id" :disabled="cardsBlocked" @click="openSettings(connection)">编辑</button>
                    <button class="btn danger vpn-button" type="button" :disabled="!cardActionEnabled(connection.id, 'delete')" @click="runCardAction(connection, 'delete')">{{ activeAction === 'delete' ? connectionActions.delete.pending : connectionActions.delete.label }}</button>
                  </div>
                  <div v-if="view.windows" class="vpn-actions">
                    <button v-for="action in runtimeActions" :key="action" class="btn vpn-button" :class="{ primary: action === 'connect' && cardActionEnabled(connection.id, action) }" type="button" :disabled="!cardActionEnabled(connection.id, action)" @click="runCardAction(connection, action)">{{ activeAction === action ? connectionActions[action].pending : connectionActions[action].label }}</button>
                    <button v-if="canUseVault(connection.client) && connection.account_ids.length" class="btn vpn-button" type="button" :disabled="!cardActionEnabled(connection.id, 'connect')" @click="connectWithAccount(connection, null)">手动登录</button>
                  </div>
                </footer>
              </article>
            </div>
          </template>
        </section>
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
