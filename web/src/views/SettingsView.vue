<template>
  <n-space vertical size="large">
    <div class="page-header">
      <div class="header-info">
        <h2 class="page-title">{{ t("settings.title") }}</h2>
        <div class="page-subtitle">
          {{ t("settings.subtitle") }}
        </div>
        <div class="page-version">
          {{ t("settings.version", { version: appVersion }) }}
        </div>
      </div>
    </div>

    <n-grid cols="1 m:2" :x-gap="16" :y-gap="16" responsive="screen">
      <n-gi>
        <n-card :title="t('settings.masterAuth.title')" class="settings-card">
          <template #header-extra>
            <n-icon :component="LockClosedOutline" size="20" />
          </template>
          <n-space vertical size="large">
            <n-alert type="warning" :show-icon="true" size="small">
              {{ t("settings.masterAuth.alert") }}
            </n-alert>
            <div>
              <div class="field-label">{{ t("settings.masterAuth.currentKey") }}</div>
              <n-input-group>
                <n-input
                  :value="masterKey"
                  readonly
                  type="password"
                  show-password-on="mousedown"
                  :placeholder="t('settings.masterAuth.noKey')"
                />
                <n-button
                  type="primary"
                  ghost
                  @click="copy"
                  :disabled="!masterKey"
                >
                  <template #icon><n-icon :component="CopyOutline" /></template>
                </n-button>
              </n-input-group>
            </div>
            <n-popconfirm @positive-click="resetKey">
              <template #trigger>
                <n-button block type="error" secondary>
                  <template #icon
                    ><n-icon :component="RefreshOutline"
                  /></template>
                  {{ t("settings.masterAuth.reset") }}
                </n-button>
              </template>
              {{ t("settings.masterAuth.resetConfirm") }}
            </n-popconfirm>
          </n-space>
        </n-card>
      </n-gi>


      <n-gi>
        <n-card :title="t('settings.autoSync.title')" class="settings-card">
          <template #header-extra>
            <n-icon :component="SyncOutline" size="20" />
          </template>
          <n-space vertical size="large">
            <n-form :model="autoSync" label-placement="top" size="medium">
              <n-form-item :label="t('settings.autoSync.label')">
                <n-space align="center">
                  <n-switch v-model:value="autoSync.enabled" />
                  <span>{{
                    autoSync.enabled ? t("common.enabled") : t("common.disabled")
                  }}</span>
                </n-space>
              </n-form-item>
              <n-form-item :label="t('settings.autoSync.interval')">
                <n-input-number
                  v-model:value="autoSync.interval_minutes"
                  :min="1"
                  :max="1440"
                  style="width: 100%"
                >
                  <template #suffix>{{ t("units.minutes") }}</template>
                </n-input-number>
              </n-form-item>
              <n-form-item :label="t('settings.autoSync.perKeyDelay')">
                <n-input-number
                  v-model:value="autoSync.request_interval_seconds"
                  :min="0"
                  :max="60"
                  style="width: 100%"
                >
                  <template #suffix>{{ t("units.seconds") }}</template>
                </n-input-number>
              </n-form-item>
            </n-form>

            <div class="sync-stats">
              <div class="sync-stat-item">
                <span class="label">{{ t("settings.autoSync.lastAttempt") }}</span>
                <span class="value">{{
                  autoSync.last_run_at ? formatDate(autoSync.last_run_at) : "-"
                }}</span>
              </div>
              <div class="sync-stat-item">
                <span class="label">{{ t("settings.autoSync.lastSuccess") }}</span>
                <span class="value success">{{
                  autoSync.last_success_at
                    ? formatDate(autoSync.last_success_at)
                    : "-"
                }}</span>
              </div>
            </div>

            <n-alert
              v-if="autoSync.last_error"
              type="error"
              size="small"
              :bordered="false"
              class="error-alert"
            >
              {{ autoSync.last_error }}
            </n-alert>

            <n-button
              type="primary"
              block
              :loading="savingAutoSync"
              @click="saveAutoSync"
            >
              {{ t("settings.autoSync.save") }}
            </n-button>
          </n-space>
        </n-card>
      </n-gi>

      <n-gi>
        <n-card :title="t('settings.logCleanup.title')" class="settings-card">
          <template #header-extra>
            <n-icon :component="TrashOutline" size="20" />
          </template>
          <n-space vertical size="large">
            <n-alert type="info" :show-icon="true" size="small">
              {{ t("settings.logCleanup.alertPrefix") }}<strong>{{
                t("settings.logCleanup.requestLogs")
              }}</strong>{{ t("settings.logCleanup.alertSuffix") }}
            </n-alert>

            <n-form :model="logCleanup" label-placement="top" size="medium">
              <n-form-item :label="t('settings.logCleanup.enableLogging')">
                <n-space align="center">
                  <n-switch v-model:value="logCleanup.logging_enabled" />
                  <span>{{
                    logCleanup.logging_enabled
                      ? t("common.enabled")
                      : t("common.disabled")
                  }}</span>
                </n-space>
              </n-form-item>
              <n-form-item :label="t('settings.logCleanup.retention')">
                <n-input-number
                  v-model:value="logCleanup.retention_days"
                  :min="0"
                  :max="3650"
                  style="width: 100%"
                >
                  <template #suffix>{{ t("units.days") }}</template>
                </n-input-number>
              </n-form-item>
            </n-form>

            <div class="sync-stats">
              <div class="sync-stat-item">
                <span class="label">{{ t("settings.logCleanup.lastCleanup") }}</span>
                <span class="value">{{
                  logCleanup.last_run_at ? formatDate(logCleanup.last_run_at) : "-"
                }}</span>
              </div>
            </div>

            <n-alert
              v-if="logCleanup.last_error"
              type="error"
              size="small"
              :bordered="false"
              class="error-alert"
            >
              {{ logCleanup.last_error }}
            </n-alert>

            <n-button
              type="primary"
              block
              :loading="savingLogCleanup"
              @click="saveLogCleanup"
            >
              {{ t("settings.logCleanup.save") }}
            </n-button>
          </n-space>
        </n-card>
      </n-gi>

      <n-gi>
        <n-card :title="t('settings.cache.title')" class="settings-card">
          <template #header-extra>
            <n-icon :component="ServerOutline" size="20" />
          </template>
          <n-space vertical size="large">
            <n-form :model="cacheSettings" label-placement="top" size="medium">
              <n-form-item :label="t('settings.cache.label')">
                <n-space align="center">
                  <n-switch v-model:value="cacheSettings.enabled" />
                  <span>{{
                    cacheSettings.enabled ? t("common.enabled") : t("common.disabled")
                  }}</span>
                </n-space>
              </n-form-item>
              <n-form-item :label="t('settings.cache.ttl')">
                <n-input-number
                  v-model:value="cacheSettings.ttl_seconds"
                  :min="60"
                  :max="604800"
                  style="width: 100%"
                >
                  <template #suffix>{{ t("units.seconds") }}</template>
                </n-input-number>
              </n-form-item>
            </n-form>

            <div class="sync-stats">
              <div class="sync-stat-item">
                <span class="label">{{ t("settings.cache.entries") }}</span>
                <span class="value">{{ cacheStatsData.entry_count }}</span>
              </div>
              <div class="sync-stat-item">
                <span class="label">{{ t("settings.cache.hits") }}</span>
                <span class="value">{{ cacheStatsData.total_hits }}</span>
              </div>
              <div class="sync-stat-item">
                <span class="label">{{ t("settings.cache.size") }}</span>
                <span class="value">{{ formatBytes(cacheStatsData.total_size_bytes) }}</span>
              </div>
            </div>

            <n-popconfirm @positive-click="clearCache">
              <template #trigger>
                <n-button block type="error" secondary>
                  <template #icon><n-icon :component="TrashOutline" /></template>
                  {{ t("settings.cache.clear") }}
                </n-button>
              </template>
              {{ t("settings.cache.clearConfirm") }}
            </n-popconfirm>

            <n-button
              type="primary"
              block
              :loading="savingCache"
              @click="saveCache"
            >
              {{ t("settings.cache.save") }}
            </n-button>
          </n-space>
        </n-card>
      </n-gi>
    </n-grid>

    <n-card :title="t('settings.proxyTokens.title')" class="settings-card">
      <template #header-extra>
        <n-icon :component="KeyOutline" size="20" />
      </template>
      <n-space vertical size="large">
        <n-alert type="info" :show-icon="true" size="small">
          {{ t("settings.proxyTokens.alert") }}
        </n-alert>
        <n-alert
          v-if="newTokenValue"
          type="success"
          :show-icon="true"
          size="small"
          closable
          @close="newTokenValue = ''"
        >
          <div style="font-weight: 600; margin-bottom: 4px">
            {{ t("settings.proxyTokens.once.title") }}
          </div>
          <div style="margin-bottom: 8px">
            {{ t("settings.proxyTokens.once.alert") }}
          </div>
          <n-input-group>
            <n-input
              :value="newTokenValue"
              readonly
              type="password"
              show-password-on="mousedown"
            />
            <n-button type="primary" ghost @click="copyNewToken">
              <template #icon><n-icon :component="CopyOutline" /></template>
            </n-button>
          </n-input-group>
        </n-alert>
        <n-space justify="space-between" align="center">
          <n-button type="primary" @click="openCreateToken">
            <template #icon><n-icon :component="AddOutline" /></template>
            {{ t("settings.proxyTokens.newToken") }}
          </n-button>
          <n-button quaternary @click="loadProxyTokens">
            <template #icon><n-icon :component="RefreshOutline" /></template>
          </n-button>
        </n-space>
        <n-data-table
          :columns="proxyTokenColumns"
          :data="proxyTokens"
          :loading="loadingTokens"
          :bordered="false"
        />
      </n-space>
    </n-card>

    <n-modal
      v-model:show="showTokenForm"
      preset="card"
      :title="
        editingToken
          ? t('settings.proxyTokens.form.edit')
          : t('settings.proxyTokens.form.create')
      "
      style="width: 520px"
    >
      <n-form :model="tokenForm" label-placement="top" size="medium">
        <n-form-item :label="t('settings.proxyTokens.form.name')">
          <n-input v-model:value="tokenForm.name" />
        </n-form-item>
        <n-form-item :label="t('settings.proxyTokens.form.quota')">
          <n-input-number
            v-model:value="tokenForm.quota_limit"
            :min="0"
            style="width: 100%"
          />
        </n-form-item>
        <n-form-item :label="t('settings.proxyTokens.form.monthly')">
          <n-space align="center">
            <n-switch v-model:value="tokenForm.monthly_refresh" />
            <span>{{
              tokenForm.monthly_refresh
                ? t("common.enabled")
                : t("common.disabled")
            }}</span>
          </n-space>
        </n-form-item>
        <n-form-item :label="t('settings.proxyTokens.form.expires')">
          <n-date-picker
            v-model:value="tokenForm.expires_at_ms"
            type="datetime"
            clearable
            style="width: 100%"
          />
        </n-form-item>
        <n-form-item
          v-if="editingToken"
          :label="t('settings.proxyTokens.form.active')"
        >
          <n-space align="center">
            <n-switch v-model:value="tokenForm.is_active" />
            <span>{{
              tokenForm.is_active ? t("common.enabled") : t("common.disabled")
            }}</span>
          </n-space>
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button @click="showTokenForm = false">{{
            t("common.cancel")
          }}</n-button>
          <n-button type="primary" :loading="savingToken" @click="saveTokenForm">
            {{ t("settings.proxyTokens.form.save") }}
          </n-button>
        </n-space>
      </template>
    </n-modal>
  </n-space>
</template>

<script setup lang="ts">
import { h, onMounted, ref } from "vue";
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDatePicker,
  NForm,
  NFormItem,
  NGi,
  NGrid,
  NIcon,
  NInput,
  NInputGroup,
  NInputNumber,
  NModal,
  NPopconfirm,
  NSpace,
  NSwitch,
  NTag,
  NTooltip,
  useMessage,
  type DataTableColumns,
} from "naive-ui";
import {
  AddOutline,
  CopyOutline,
  CreateOutline,
  KeyOutline,
  LockClosedOutline,
  RefreshOutline,
  ServerOutline,
  SyncOutline,
  TrashOutline,
} from "@vicons/ionicons5";
import { api, setMasterKey as storeMasterKey } from "../api/client";
import { writeClipboardText } from "../utils/clipboard";
import { locale, t } from "../i18n";

const message = useMessage();
const appVersion = __APP_VERSION__;
const masterKey = ref("");
const savingAutoSync = ref(false);

type ProxyTokenItem = {
  id: number;
  token: string;
  name: string;
  quota_limit: number;
  monthly_refresh: boolean;
  used_total: number;
  used_period: number;
  used_today: number;
  used_month: number;
  expires_at: string | null;
  is_active: boolean;
  is_legacy: boolean;
  created_at: string;
};

const proxyTokens = ref<ProxyTokenItem[]>([]);
const loadingTokens = ref(false);
const savingToken = ref(false);
const newTokenValue = ref("");
const showTokenForm = ref(false);
const editingToken = ref<ProxyTokenItem | null>(null);
const tokenForm = ref<{
  name: string;
  quota_limit: number;
  monthly_refresh: boolean;
  expires_at_ms: number | null;
  is_active: boolean;
}>({
  name: "",
  quota_limit: 0,
  monthly_refresh: false,
  expires_at_ms: null,
  is_active: true,
});
const savingLogCleanup = ref(false);
const savingCache = ref(false);

const cacheSettings = ref<{
  enabled: boolean;
  ttl_seconds: number;
}>({
  enabled: false,
  ttl_seconds: 43200,
});

const cacheStatsData = ref<{
  entry_count: number;
  total_hits: number;
  total_size_bytes: number;
}>({
  entry_count: 0,
  total_hits: 0,
  total_size_bytes: 0,
});

const autoSync = ref<{
  enabled: boolean;
  interval_minutes: number;
  request_interval_seconds: number;
  last_run_at: string | null;
  last_success_at: string | null;
  last_error: string;
}>({
  enabled: false,
  interval_minutes: 60,
  request_interval_seconds: 0,
  last_run_at: null,
  last_success_at: null,
  last_error: "",
});

const logCleanup = ref<{
  logging_enabled: boolean;
  retention_days: number;
  last_run_at: string | null;
  last_error: string;
}>({
  logging_enabled: true,
  retention_days: 30,
  last_run_at: null,
  last_error: "",
});

function formatDate(dateStr: string) {
  const date = new Date(dateStr);
  return date.toLocaleString(locale.value);
}

function normalizeAutoSyncIntervalMinutes(value: unknown): number {
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) return 60;
  return Math.min(1440, Math.max(1, Math.floor(parsed)));
}

function normalizeAutoSyncRequestIntervalSeconds(value: unknown): number {
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) return 0;
  return Math.min(60, Math.max(0, Math.floor(parsed)));
}

async function load() {
  try {
    const { data } = await api.get<{ master_key: string }>(
      "/api/settings/master-key"
    );
    masterKey.value = data.master_key;
  } catch (err: any) {
    message.error(err?.response?.data?.error ?? t("settings.errors.loadMasterKey"));
  }
}

async function loadAutoSync() {
  try {
    const { data } = await api.get<{
      enabled: boolean;
      interval_minutes: number;
      request_interval_seconds: number;
      last_run_at: string | null;
      last_success_at: string | null;
      last_error: string;
    }>("/api/settings/auto-sync");
    autoSync.value = {
      enabled: data.enabled,
      interval_minutes: normalizeAutoSyncIntervalMinutes(data.interval_minutes),
      request_interval_seconds: normalizeAutoSyncRequestIntervalSeconds(
        data.request_interval_seconds
      ),
      last_run_at: data.last_run_at,
      last_success_at: data.last_success_at,
      last_error: data.last_error ?? "",
    };
  } catch (err: any) {
    message.error(
      err?.response?.data?.error ?? t("settings.errors.loadAutoSync")
    );
  }
}

async function saveAutoSync() {
  savingAutoSync.value = true;
  try {
    const payload = {
      enabled: autoSync.value.enabled,
      interval_minutes: normalizeAutoSyncIntervalMinutes(
        autoSync.value.interval_minutes
      ),
      request_interval_seconds: normalizeAutoSyncRequestIntervalSeconds(
        autoSync.value.request_interval_seconds
      ),
    };
    await api.put("/api/settings/auto-sync", {
      ...payload,
    });
    await loadAutoSync();
    message.success(t("settings.messages.updated"));
  } catch (err: any) {
    message.error(err?.response?.data?.error ?? t("common.saveFailed"));
  } finally {
    savingAutoSync.value = false;
  }
}

async function loadLogCleanup() {
  try {
    const { data } = await api.get<{
      logging_enabled: boolean;
      retention_days: number;
      last_run_at: string | null;
      last_error: string;
    }>("/api/settings/log-cleanup");
    logCleanup.value = {
      logging_enabled: data.logging_enabled ?? true,
      retention_days: data.retention_days,
      last_run_at: data.last_run_at,
      last_error: data.last_error ?? "",
    };
  } catch (err: any) {
    message.error(
      err?.response?.data?.error ?? t("settings.errors.loadLogCleanup")
    );
  }
}

async function saveLogCleanup() {
  savingLogCleanup.value = true;
  try {
    await api.put("/api/settings/log-cleanup", {
      logging_enabled: logCleanup.value.logging_enabled,
      retention_days: logCleanup.value.retention_days,
    });
    await loadLogCleanup();
    message.success(t("settings.messages.updated"));
  } catch (err: any) {
    message.error(err?.response?.data?.error ?? t("common.saveFailed"));
  } finally {
    savingLogCleanup.value = false;
  }
}

async function loadCache() {
  try {
    const [settingsRes, statsRes] = await Promise.all([
      api.get<{ enabled: boolean; ttl_seconds: number }>("/api/settings/cache"),
      api.get<{ entry_count: number; total_hits: number; total_size_bytes: number }>("/api/cache/stats"),
    ]);
    cacheSettings.value = {
      enabled: settingsRes.data.enabled,
      ttl_seconds: settingsRes.data.ttl_seconds,
    };
    cacheStatsData.value = {
      entry_count: statsRes.data.entry_count,
      total_hits: statsRes.data.total_hits,
      total_size_bytes: statsRes.data.total_size_bytes,
    };
  } catch (err: any) {
    message.error(err?.response?.data?.error ?? t("settings.errors.loadCache"));
  }
}

async function saveCache() {
  savingCache.value = true;
  try {
    await api.put("/api/settings/cache", {
      enabled: cacheSettings.value.enabled,
      ttl_seconds: cacheSettings.value.ttl_seconds,
    });
    await loadCache();
    message.success(t("settings.messages.updated"));
  } catch (err: any) {
    message.error(err?.response?.data?.error ?? t("common.saveFailed"));
  } finally {
    savingCache.value = false;
  }
}

async function clearCache() {
  try {
    await api.delete("/api/cache");
    await loadCache();
    message.success(t("settings.messages.updated"));
  } catch (err: any) {
    message.error(err?.response?.data?.error ?? t("common.deleteFailed"));
  }
}

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, i);
  return `${value.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

async function copy() {
  try {
    await writeClipboardText(masterKey.value);
    message.success(t("common.copiedToClipboard"));
  } catch {
    message.error(t("common.copyFailed"));
  }
}

async function loadProxyTokens() {
  loadingTokens.value = true;
  try {
    const { data } = await api.get<{ items: ProxyTokenItem[] }>(
      "/api/proxy-tokens"
    );
    proxyTokens.value = data.items;
  } catch (err: any) {
    message.error(
      err?.response?.data?.error ?? t("settings.errors.loadProxyTokens")
    );
  } finally {
    loadingTokens.value = false;
  }
}

function openCreateToken() {
  editingToken.value = null;
  tokenForm.value = {
    name: "",
    quota_limit: 0,
    monthly_refresh: false,
    expires_at_ms: null,
    is_active: true,
  };
  showTokenForm.value = true;
}

function openEditToken(row: ProxyTokenItem) {
  editingToken.value = row;
  tokenForm.value = {
    name: row.name,
    quota_limit: row.quota_limit,
    monthly_refresh: row.monthly_refresh,
    expires_at_ms: row.expires_at ? new Date(row.expires_at).getTime() : null,
    is_active: row.is_active,
  };
  showTokenForm.value = true;
}

async function saveTokenForm() {
  savingToken.value = true;
  try {
    const payload = {
      name: tokenForm.value.name,
      quota_limit: tokenForm.value.quota_limit,
      monthly_refresh: tokenForm.value.monthly_refresh,
      expires_at: tokenForm.value.expires_at_ms
        ? new Date(tokenForm.value.expires_at_ms).toISOString()
        : "",
    };
    if (editingToken.value) {
      await api.put(`/api/proxy-tokens/${editingToken.value.id}`, {
        ...payload,
        is_active: tokenForm.value.is_active,
      });
      message.success(t("settings.messages.proxyTokenUpdated"));
    } else {
      const { data } = await api.post<{
        item: ProxyTokenItem;
        token: string;
      }>("/api/proxy-tokens", payload);
      newTokenValue.value = data.token;
      message.success(t("settings.messages.proxyTokenCreated"));
    }
    showTokenForm.value = false;
    await loadProxyTokens();
  } catch (err: any) {
    message.error(err?.response?.data?.error ?? t("common.saveFailed"));
  } finally {
    savingToken.value = false;
  }
}

async function copyTokenValue(row: ProxyTokenItem) {
  try {
    const { data } = await api.get<{ token: string }>(
      `/api/proxy-tokens/${row.id}/raw`
    );
    await writeClipboardText(data.token);
    message.success(t("common.copiedToClipboard"));
  } catch {
    message.error(t("common.copyFailed"));
  }
}

async function copyNewToken() {
  try {
    await writeClipboardText(newTokenValue.value);
    message.success(t("common.copiedToClipboard"));
  } catch {
    message.error(t("common.copyFailed"));
  }
}

async function resetToken(row: ProxyTokenItem) {
  try {
    const { data } = await api.post<{ token: string }>(
      `/api/proxy-tokens/${row.id}/reset`
    );
    newTokenValue.value = data.token;
    await loadProxyTokens();
    message.success(t("settings.messages.proxyTokenReset"));
  } catch (err: any) {
    message.error(err?.response?.data?.error ?? t("common.resetFailed"));
  }
}

async function deleteToken(row: ProxyTokenItem) {
  try {
    await api.delete(`/api/proxy-tokens/${row.id}`);
    await loadProxyTokens();
    message.success(t("settings.messages.proxyTokenDeleted"));
  } catch (err: any) {
    const code = err?.response?.data?.error;
    message.error(
      code === "cannot_delete_legacy"
        ? t("settings.proxyTokens.cannotDeleteLegacy")
        : code ?? t("common.deleteFailed")
    );
  }
}

async function toggleTokenActive(row: ProxyTokenItem, value: boolean) {
  try {
    await api.put(`/api/proxy-tokens/${row.id}`, { is_active: value });
    await loadProxyTokens();
  } catch (err: any) {
    message.error(err?.response?.data?.error ?? t("common.updateFailed"));
    await loadProxyTokens();
  }
}

const proxyTokenColumns: DataTableColumns<ProxyTokenItem> = [
  {
    title: () => t("settings.proxyTokens.table.name"),
    key: "name",
    render: (row) =>
      h(
        NSpace,
        { align: "center", size: "small" },
        {
          default: () => [
            h("span", { style: "font-weight: 500" }, row.name),
            row.is_legacy
              ? h(
                  NTag,
                  { size: "tiny", type: "info", round: true, bordered: false },
                  { default: () => t("settings.proxyTokens.legacy") }
                )
              : null,
          ],
        }
      ),
  },
  {
    title: () => t("settings.proxyTokens.table.token"),
    key: "token",
    render: (row) =>
      h(
        NSpace,
        { align: "center", size: "small" },
        {
          default: () => [
            h("code", { class: "key-code" }, row.token),
            h(
              NButton,
              {
                size: "tiny",
                quaternary: true,
                circle: true,
                onClick: () => copyTokenValue(row),
              },
              { icon: () => h(NIcon, { component: CopyOutline }) }
            ),
          ],
        }
      ),
  },
  {
    title: () => t("settings.proxyTokens.table.quota"),
    key: "quota_limit",
    align: "center",
    render: (row) =>
      row.quota_limit > 0 ? String(row.quota_limit) : t("settings.proxyTokens.unlimited"),
  },
  {
    title: () => t("settings.proxyTokens.table.monthly"),
    key: "monthly_refresh",
    align: "center",
    render: (row) =>
      h(
        NTag,
        {
          size: "small",
          type: row.monthly_refresh ? "success" : "default",
          bordered: false,
        },
        {
          default: () =>
            row.monthly_refresh ? t("common.enabled") : t("common.disabled"),
        }
      ),
  },
  {
    title: () => t("settings.proxyTokens.table.usedToday"),
    key: "used_today",
    align: "center",
    render: (row) => String(row.used_today),
  },
  {
    title: () => t("settings.proxyTokens.table.usedMonth"),
    key: "used_month",
    align: "center",
    render: (row) => String(row.used_month),
  },
  {
    title: () => t("settings.proxyTokens.table.usedTotal"),
    key: "used_total",
    align: "center",
    render: (row) => String(row.used_total),
  },
  {
    title: () => t("settings.proxyTokens.table.expires"),
    key: "expires_at",
    render: (row) =>
      row.expires_at
        ? formatDate(row.expires_at)
        : t("settings.proxyTokens.noExpiry"),
  },
  {
    title: () => t("settings.proxyTokens.table.status"),
    key: "is_active",
    align: "center",
    render: (row) =>
      h(NSwitch, {
        size: "small",
        value: row.is_active,
        onUpdateValue: (v: boolean) => toggleTokenActive(row, v),
      }),
  },
  {
    title: () => t("settings.proxyTokens.table.actions"),
    key: "actions",
    align: "right",
    render: (row) =>
      h(
        NSpace,
        { size: "small", justify: "end" },
        {
          default: () => [
            h(
              NTooltip,
              {},
              {
                trigger: () =>
                  h(
                    NButton,
                    {
                      size: "small",
                      quaternary: true,
                      circle: true,
                      onClick: () => openEditToken(row),
                    },
                    { icon: () => h(NIcon, { component: CreateOutline }) }
                  ),
                default: () => t("settings.proxyTokens.form.edit"),
              }
            ),
            h(
              NPopconfirm,
              { onPositiveClick: () => resetToken(row) },
              {
                trigger: () =>
                  h(
                    NButton,
                    { size: "small", quaternary: true, circle: true },
                    { icon: () => h(NIcon, { component: RefreshOutline }) }
                  ),
                default: () => t("settings.proxyTokens.resetConfirm"),
              }
            ),
            h(
              NPopconfirm,
              { onPositiveClick: () => deleteToken(row) },
              {
                trigger: () =>
                  h(
                    NButton,
                    {
                      size: "small",
                      quaternary: true,
                      circle: true,
                      disabled: row.is_legacy,
                    },
                    { icon: () => h(NIcon, { component: TrashOutline }) }
                  ),
                default: () => t("settings.proxyTokens.deleteConfirm"),
              }
            ),
          ],
        }
      ),
  },
];

async function resetKey() {
  try {
    const { data } = await api.post<{ master_key: string }>(
      "/api/settings/master-key/reset"
    );
    masterKey.value = data.master_key;
    storeMasterKey(masterKey.value);
    message.success(t("settings.messages.masterKeyReset"));
  } catch (err: any) {
    message.error(err?.response?.data?.error ?? t("common.resetFailed"));
  }
}

onMounted(async () => {
  await load();
  await loadProxyTokens();
  await loadAutoSync();
  await loadLogCleanup();
  await loadCache();
});
</script>

<style scoped>
.page-header {
  margin-bottom: 8px;
}

.header-info {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.page-title {
  margin: 0;
  font-size: 24px;
  font-weight: 700;
}

.page-subtitle {
  color: #888;
  font-size: 14px;
}

.page-version {
  color: #999;
  font-size: 12px;
  font-family: monospace;
}

.settings-card {
  border-radius: 12px;
  height: 100%;
}

.field-label {
  font-size: 14px;
  font-weight: 500;
  margin-bottom: 8px;
  color: #666;
}

.sync-stats {
  background: rgba(0, 0, 0, 0.02);
  padding: 12px;
  border-radius: 8px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.sync-stat-item {
  display: flex;
  justify-content: space-between;
  font-size: 13px;
}

.sync-stat-item .label {
  color: #888;
}

.sync-stat-item .value {
  font-family: monospace;
  font-weight: 500;
}

.sync-stat-item .value.success {
  color: #18a058;
}

.error-alert {
  margin-top: 8px;
}
</style>
