<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useTemplateRef } from "vue";
import { openUrl } from "@tauri-apps/plugin-opener";
import { api, type VpnConnection, type VpnDeskView, type VpnPortal, type VpnWorkbench as Store } from "../../lib/tauri";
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
const askAccount = ref(false);
const pending = ref<{ portal: VpnPortal; sessionId: number; accountId: string | null } | null>(null);
let disposed = false;

const store = computed(() => view.value?.workbench);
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
const steps = computed(() => ["选择账号并唤起 VPN", "在官方客户端完成登录", selected.value?.target_kind === "app" ? "手动打开本机应用" : "打开目标网页"]);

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
function connectionNote(connection: VpnConnection) {
  if (!view.value?.windows) return "此平台不启动 VPN 客户端。";
  if (connection.client === "tailscale") return "目前不支持从 Sealbox 发起 Tailscale 连接。";
  if (connection.program.trim()) return "将启动指定程序，不再自动检测。";
  const path = detectedPath(connection.client);
  if (path) return `已检测到：${path}`;
  return "未在默认安装路径检测到。可手动选择程序，例如 aTrust 的 aTrustTray.exe。";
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
  if (!portal.account_ids.length) return "客户端登录";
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
async function load() {
  loading.value = true;
  resetFeedback();
  try {
    view.value = await api.vpnGet();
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
  if (pending.value) void api.vpnCancel(pending.value.sessionId).catch(() => {});
});

async function abandonPending() {
  const current = pending.value;
  if (!current) return;
  await api.vpnCancel(current.sessionId);
  pending.value = null;
}
async function selectPortal(id: string) {
  if (id === selectedId.value || busy.value) return;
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
async function openSettings() {
  if (!view.value || busy.value) return;
  busy.value = true;
  try {
    await abandonPending();
    resetFeedback();
    draft.value = JSON.parse(JSON.stringify(view.value.workbench));
    editPortalId.value = selectedId.value;
    editConnectionId.value = selectedConnection.value?.id ?? draft.value?.connections[0]?.id ?? "";
    query.value = "";
    settingsTab.value = !store.value?.portals.length && !store.value?.connections.length ? "connections" : "portals";
  } catch (err) {
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}
function closeSettings() {
  draft.value = null;
  resetFeedback();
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
    syncSelection(editPortalId.value);
    closeSettings();
    saveNotice.value = "VPN 设置已保存。";
    await nextTick();
    portalList.value?.querySelector<HTMLButtonElement>('[aria-pressed="true"]')?.focus();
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
  const started = await api.vpnConnect(portal.connection_id);
  if (disposed || !started.started) {
    await api.vpnCancel(started.session_id);
    if (!disposed) error.value = started.message;
    return;
  }
  pending.value = { portal, sessionId: started.session_id, accountId };
}
async function openPortal(explicitSwitch = false) {
  const portal = selected.value;
  if (!portal || !view.value?.windows || busy.value || pending.value) return;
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
  if (!portal || busy.value || !askAccount.value || !selectableAccounts.value.some((item) => item.id === id)) return;
  resetFeedback();
  busy.value = true;
  try { await startConnection(portal, id); } catch (err) { error.value = String(err); } finally { busy.value = false; }
}
async function finish() {
  const current = pending.value;
  if (!current || busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    await api.vpnFinishOpen(current.sessionId);
    if (disposed) return;
    if (current.portal.target_kind === "url") await openUrl(current.portal.target);
    pending.value = null;
    message.value = current.portal.target_kind === "url" ? "已请求浏览器打开目标网页。" : "登录步骤已结束，请手动打开本机应用。";
  } catch (err) {
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}
async function cancel() {
  if (busy.value) return;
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
          <p>{{ draft ? '管理连接和访问入口，并绑定密码库里的 VPN 账号。' : '选择要访问的网站或应用，Sealbox 会唤起对应的 VPN 客户端。' }}</p>
        </div>
        <button v-if="draft" class="btn vpn-button" type="button" :disabled="saving" @click="closeSettings">
          <svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.back" /></svg>{{ dirty ? '放弃修改并返回' : '返回访问' }}
        </button>
        <button v-else class="btn vpn-button" type="button" :disabled="!view || busy" @click="openSettings">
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
                <label class="vpn-field">连接名称<input v-model="editingConnection.label" placeholder="例如：办公 VPN" /></label>
                <label class="vpn-field">VPN 客户端<select v-model="editingConnection.client"><option v-for="client in clients" :key="client.id" :value="client.id">{{ client.label }}</option></select></label>
                <label class="vpn-field">网关或配置名（可选）<input v-model="editingConnection.gateway" placeholder="仅作参考，不填写密码" /></label>
                <label class="vpn-field">客户端程序（可选）
                  <span class="vpn-path">
                    <input v-model="editingConnection.program" placeholder="留空则自动检测" spellcheck="false" />
                    <button class="btn vpn-button" type="button" @click="pickProgram(editingConnection)">浏览</button>
                    <button v-if="editingConnection.program.trim()" class="btn vpn-button" type="button" @click="editingConnection.program = ''">清除</button>
                  </span>
                </label>
                <p class="vpn-notice">{{ connectionNote(editingConnection) }}</p>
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
        <div class="vpn-grid">
          <section class="vpn-panel" aria-label="访问入口">
            <header class="vpn-panel-head"><h2>访问入口</h2><span class="vpn-muted">{{ view.workbench.portals.length }} 个入口</span></header>
            <div v-if="view.workbench.portals.length" ref="portalList" class="vpn-list">
              <button v-for="portal in view.workbench.portals" :key="portal.id" type="button" class="vpn-row" :aria-pressed="portal.id === selectedId" :disabled="busy" @click="selectPortal(portal.id)">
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
                <button class="btn primary vpn-button" type="button" :disabled="busy || !!pending || askAccount || !view.windows" @click="openPortal()">{{ message ? '再次访问' : '访问' }}<svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.arrow" /></svg></button>
              </div>
              <div class="vpn-binding">
                <svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.key" /></svg>
                <div class="vpn-row-text">
                  <strong>{{ pending?.accountId ? accountTitle(pending.accountId) : selected.account_ids.length ? '已绑定 VPN 账号' : '未绑定 VPN 账号' }}</strong>
                  <small>{{ pending?.accountId ? '本次选择 · 请在客户端确认实际登录账号' : !selected.ask_each_time && selected.default_account_id ? `默认账号 · ${accountTitle(selected.default_account_id)}` : selected.account_ids.length > 1 ? `${selected.account_ids.length} 个账号 · 访问时选择` : selected.account_ids.length === 1 ? accountTitle(selected.account_ids[0]) : '使用客户端自己的登录设置' }}</small>
                </div>
                <span class="vpn-pill vpn-pill-accent">手动登录</span>
              </div>
              <p v-if="error" class="vpn-notice vpn-warning" role="alert">{{ error }}</p>
              <div v-if="askAccount" class="vpn-notice vpn-choices">
                <strong>选择本次使用的账号</strong>
                <button v-for="account in selectableAccounts" :key="account.id" class="btn vpn-button vpn-account-choice" type="button" :disabled="busy" @click="connectAs(account.id)">{{ account.title }}<small v-if="account.account">{{ account.account }}</small></button>
              </div>
              <div v-else-if="pending" class="vpn-notice vpn-warning" role="status">
                <strong>请在官方客户端完成登录</strong><p>Sealbox 不会自动填写密码，也不会检测目标是否可达。</p>
              </div>
              <div v-else-if="message" class="vpn-notice vpn-success" role="status">{{ message }}</div>
              <div v-else-if="busy" class="vpn-notice" role="status">正在准备 VPN 连接…</div>
              <div v-else class="vpn-notice" :class="{ 'vpn-warning': clientMissing }"><strong>{{ clientMissing ? '未找到客户端' : '等待访问' }}</strong><p>{{ clientMissing ? '默认安装路径里没有这个程序。打开入口设置，在对应连接里指定客户端程序。' : '请在 VPN 客户端完成登录，再继续打开目标。' }}</p></div>
              <ol class="vpn-steps">
                <li v-for="(label, index) in steps" :key="label" :class="{ 'vpn-step-done': index < step && !(index === 2 && selected.target_kind === 'app'), 'vpn-step-active': index === step || (step === 3 && index === 2 && selected.target_kind === 'app') }">
                  <span>{{ index < step && !(index === 2 && selected.target_kind === 'app') ? '✓' : index + 1 }}</span>{{ label }}
                </li>
              </ol>
              <div v-if="pending || askAccount || (canChooseOther && view.windows)" class="vpn-actions">
                <button v-if="pending" class="btn primary vpn-button" type="button" :disabled="busy" @click="finish">{{ selected.target_kind === 'app' ? '确认登录完成' : '登录完成后打开' }}</button>
                <button v-if="pending || askAccount" class="btn vpn-button" type="button" :disabled="busy" @click="cancel">取消</button>
                <button v-else class="btn vpn-button" type="button" :disabled="busy" @click="openPortal(true)">使用其他账号</button>
              </div>
            </div>
          </section>
          <section v-else class="vpn-panel vpn-empty">
            <span class="vpn-tile"><svg class="vpn-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="icons.shield" /></svg></span>
            <h2>还没有访问入口</h2><p>先添加 VPN 连接，再配置要访问的网站或应用。</p>
            <button class="btn primary vpn-button" type="button" :disabled="busy" @click="openSettings">配置第一个入口</button>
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
