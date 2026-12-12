<script setup lang="ts">
import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Label,
  NativeSelect,
  Textarea,
  toast,
} from "@monaca/ui";
import { Link2, Plus, Trash2 } from "lucide-vue-next";
import { computed, ref } from "vue";
import { useRoute } from "vue-router";

import { describeError } from "@/api/contract";
import type { CreateMcpServerRequest, McpServer, McpServerRequest } from "@/api/types";
import DataView from "@/components/DataView.vue";
import type { DataColumn } from "@/components/data-view";
import PageHeader from "@/components/PageHeader.vue";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import {
  useCreateMcpServer,
  useDeleteMcpServer,
  useMcpServers,
  useUpdateMcpServer,
} from "@/queries";
import { useUiStore } from "@/stores/ui";

/**
 * MCP servers — the registry behind `/t/{tenant}/mcp/{name}` (R3).
 *
 * What an operator configures here is not a container but a decision: which upstream an agent may
 * reach, how this server proves itself to that upstream, which scopes an access token needs for each
 * tool, and whether a signed identity travels with the call. Secrets are write-only — the server
 * reports only whether one is set.
 *
 * A server whose `upstream_auth` is `oauth` also needs one browser visit per person: the "Connect"
 * action opens the Token Vault flow and returns to this page with `?connected=<name>`.
 */
const ui = useUiStore();
const route = useRoute();
const canWrite = useCanWrite();

const servers = useMcpServers();
const createServer = useCreateMcpServer();
const updateServer = useUpdateMcpServer();
const deleteServer = useDeleteMcpServer();

type UpstreamAuth = McpServer["upstream_auth"];
type IdentityMode = McpServer["identity_mode"];

interface Form {
  name: string;
  display_name: string;
  url: string;
  enabled: boolean;
  upstream_auth: UpstreamAuth;
  identity_mode: IdentityMode;
  static_headers: string;
  oauth_authorization_endpoint: string;
  oauth_token_endpoint: string;
  oauth_client_id: string;
  oauth_client_secret: string;
  oauth_scopes: string;
  tool_scopes: string;
}

const emptyForm = (): Form => ({
  name: "",
  display_name: "",
  url: "",
  enabled: true,
  upstream_auth: "none",
  identity_mode: "jwt",
  static_headers: "",
  oauth_authorization_endpoint: "",
  oauth_token_endpoint: "",
  oauth_client_id: "",
  oauth_client_secret: "",
  oauth_scopes: "",
  tool_scopes: "",
});

const open = ref(false);
const editing = ref<McpServer | null>(null);
const form = ref<Form>(emptyForm());
const submitting = ref(false);
const formError = ref<string | null>(null);
const confirmDelete = ref<McpServer | null>(null);

/** `?connected=` is the Token Vault's return leg; it is a receipt, not state we keep. */
const connected = computed(() => {
  const value = route.query.connected;
  return typeof value === "string" ? value : null;
});

function openCreate(): void {
  editing.value = null;
  form.value = emptyForm();
  formError.value = null;
  open.value = true;
}

function openEdit(row: McpServer): void {
  editing.value = row;
  formError.value = null;
  form.value = {
    name: row.name,
    display_name: row.display_name,
    url: row.url,
    enabled: row.enabled,
    upstream_auth: row.upstream_auth,
    identity_mode: row.identity_mode,
    static_headers: "",
    oauth_authorization_endpoint: row.oauth_authorization_endpoint ?? "",
    oauth_token_endpoint: row.oauth_token_endpoint ?? "",
    oauth_client_id: row.oauth_client_id ?? "",
    oauth_client_secret: "",
    oauth_scopes: row.oauth_scopes.join(" "),
    tool_scopes:
      Object.keys(row.tool_scopes).length === 0 ? "" : JSON.stringify(row.tool_scopes, null, 2),
  };
  open.value = true;
}

function parseHeaders(raw: string): Record<string, string> | null {
  const text = raw.trim();
  if (text === "") return null;
  const parsed: unknown = JSON.parse(text);
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(t("mcpServers.headersInvalid"));
  }
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof value !== "string") throw new Error(t("mcpServers.headersInvalid"));
    out[key] = value;
  }
  return out;
}

function parseToolScopes(raw: string): Record<string, string[]> {
  const text = raw.trim();
  if (text === "") return {};
  const parsed: unknown = JSON.parse(text);
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(t("mcpServers.toolScopesInvalid"));
  }
  const out: Record<string, string[]> = {};
  for (const [tool, scopes] of Object.entries(parsed as Record<string, unknown>)) {
    if (!Array.isArray(scopes) || scopes.some((scope) => typeof scope !== "string")) {
      throw new Error(t("mcpServers.toolScopesInvalid"));
    }
    out[tool] = scopes as string[];
  }
  return out;
}

function payload(): McpServerRequest {
  const headers = parseHeaders(form.value.static_headers);
  const wantsStatic = form.value.upstream_auth === "static_header";
  const wantsOAuth = form.value.upstream_auth === "oauth";
  const body: McpServerRequest = {
    display_name: form.value.display_name.trim() === "" ? undefined : form.value.display_name,
    url: form.value.url,
    enabled: form.value.enabled,
    upstream_auth: form.value.upstream_auth,
    identity_mode: form.value.identity_mode,
    oauth_scopes: form.value.oauth_scopes
      .split(/\s+/)
      .map((scope) => scope.trim())
      .filter((scope) => scope !== ""),
    tool_scopes: parseToolScopes(form.value.tool_scopes),
  };
  if (wantsStatic) body.static_headers = headers ?? {};
  if (wantsOAuth) {
    body.oauth = {
      authorization_endpoint: form.value.oauth_authorization_endpoint,
      token_endpoint: form.value.oauth_token_endpoint,
      client_id: form.value.oauth_client_id,
    };
    // An empty string is "clear it"; omitting the field keeps whatever is stored.
    if (form.value.oauth_client_secret !== "") {
      body.oauth.client_secret = form.value.oauth_client_secret;
    }
  }
  return body;
}

async function submit(): Promise<void> {
  formError.value = null;
  submitting.value = true;
  try {
    const body = payload();
    if (editing.value === null) {
      const created = await createServer.mutateAsync({
        ...body,
        name: form.value.name.trim(),
        url: form.value.url,
        upstream_auth: form.value.upstream_auth,
      } as CreateMcpServerRequest);
      toast({
        title: t("mcpServers.created", { name: created.name }),
        variant: "success",
      });
    } else {
      await updateServer.mutateAsync({ name: editing.value.name, body });
      toast({
        title: t("mcpServers.updated", { name: editing.value.name }),
        variant: "success",
      });
    }
    open.value = false;
  } catch (error) {
    formError.value = describeError(error).title;
  } finally {
    submitting.value = false;
  }
}

async function confirmDeleteNow(): Promise<void> {
  const target = confirmDelete.value;
  if (target === null) return;
  confirmDelete.value = null;
  try {
    await deleteServer.mutateAsync({ name: target.name });
    toast({
      title: t("mcpServers.deleted", { name: target.name }),
      variant: "success",
    });
  } catch {
    toast({ title: t("common.actionFailed"), variant: "error" });
  }
}

/** The Token Vault flow, opened in a new tab so the operator keeps their place. */
function connectUrl(row: McpServer): string {
  const tenant = ui.tenant;
  return `/t/${encodeURIComponent(tenant)}/${row.connect_path}`;
}

const columns = computed<DataColumn[]>(() => [
  { key: "name", label: t("mcpServers.colName"), sortable: true },
  { key: "url", label: t("mcpServers.colUrl"), class: "mono" },
  { key: "upstream_auth", label: t("mcpServers.colAuth") },
  { key: "identity_mode", label: t("mcpServers.colIdentity") },
  { key: "toolCount", label: t("mcpServers.colTools"), align: "end" },
  { key: "actions", label: "", align: "end" },
]);

const rows = computed<McpServer[]>(() => servers.data.value?.items ?? []);
</script>

<template>
  <div class="page">
    <PageHeader :title="t('mcpServers.title')" :subtitle="t('mcpServers.subtitle')">
      <template #actions>
        <Button v-if="canWrite" variant="primary" @click="openCreate">
          <Plus :size="16" />
          {{ t("mcpServers.new") }}
        </Button>
      </template>
    </PageHeader>

    <p v-if="connected" class="receipt">{{ t("mcpServers.connected", { name: connected }) }}</p>

    <QueryBoundary :query="servers">
      <DataView
        :rows="rows"
        :columns="columns"
        :empty="t('mcpServers.empty')"
        :row-key="(row) => row.name"
        storage-key="mcp-servers"
      >
        <template #cell-toolCount="{ row }">
          {{ Object.keys(row.tool_scopes).length }}
        </template>
        <template #cell-url="{ row }">
          <span class="mono">{{ row.url }}</span>
        </template>
        <template #cell-upstream_auth="{ row }">
          <Badge>{{ t(`mcpServers.auth.${row.upstream_auth}`) }}</Badge>
        </template>
        <template #cell-identity_mode="{ row }">
          <Badge>{{ t(`mcpServers.identity.${row.identity_mode}`) }}</Badge>
        </template>
        <template #cell-actions="{ row }">
          <!-- `tool_scopes` is what the proxy enforces, so the count is shown, not derived state. -->
          <div class="row-actions">
            <a
              v-if="row.upstream_auth === 'oauth'"
              class="link"
              :href="connectUrl(row)"
              target="_blank"
              rel="noreferrer"
            >
              <Link2 :size="14" />
              {{ t("mcpServers.connect") }}
            </a>
            <Button v-if="canWrite" variant="ghost" size="sm" @click="openEdit(row)">
              {{ t("common.edit") }}
            </Button>
            <Button v-if="canWrite" variant="ghost" size="sm" @click="confirmDelete = row">
              <Trash2 :size="14" />
            </Button>
          </div>
        </template>
      </DataView>
    </QueryBoundary>

    <Dialog v-model:open="open">
      <DialogContent class="dialog">
        <DialogHeader>
          <DialogTitle>
            {{ editing === null ? t("mcpServers.new") : t("mcpServers.edit", { name: editing.name }) }}
          </DialogTitle>
          <DialogDescription>{{ t("mcpServers.dialogHint") }}</DialogDescription>
        </DialogHeader>

        <div class="form">
          <Label v-if="editing === null" for="mcp-name">{{ t("mcpServers.name") }}</Label>
          <Input
            v-if="editing === null"
            id="mcp-name"
            v-model="form.name"
            :placeholder="t('mcpServers.namePlaceholder')"
          />

          <Label for="mcp-display">{{ t("mcpServers.displayName") }}</Label>
          <Input id="mcp-display" v-model="form.display_name" />

          <Label for="mcp-url">{{ t("mcpServers.url") }}</Label>
          <Input id="mcp-url" v-model="form.url" placeholder="https://mcp.example.com/mcp" />

          <Label for="mcp-auth">{{ t("mcpServers.upstreamAuth") }}</Label>
          <NativeSelect id="mcp-auth" v-model="form.upstream_auth">
            <option value="none">{{ t("mcpServers.auth.none") }}</option>
            <option value="static_header">{{ t("mcpServers.auth.static_header") }}</option>
            <option value="oauth">{{ t("mcpServers.auth.oauth") }}</option>
          </NativeSelect>

          <template v-if="form.upstream_auth === 'static_header'">
            <Label for="mcp-headers">{{ t("mcpServers.staticHeaders") }}</Label>
            <Textarea
              id="mcp-headers"
              v-model="form.static_headers"
              rows="3"
              :placeholder='{"X-Api-Key": "…"}'
            />
            <p class="hint">{{ t("mcpServers.staticHeadersHint") }}</p>
          </template>

          <template v-if="form.upstream_auth === 'oauth'">
            <Label for="mcp-authorize">{{ t("mcpServers.authorizationEndpoint") }}</Label>
            <Input id="mcp-authorize" v-model="form.oauth_authorization_endpoint" />
            <Label for="mcp-token">{{ t("mcpServers.tokenEndpoint") }}</Label>
            <Input id="mcp-token" v-model="form.oauth_token_endpoint" />
            <Label for="mcp-client">{{ t("mcpServers.clientId") }}</Label>
            <Input id="mcp-client" v-model="form.oauth_client_id" />
            <Label for="mcp-secret">{{ t("mcpServers.clientSecret") }}</Label>
            <Input
              id="mcp-secret"
              v-model="form.oauth_client_secret"
              type="password"
              :placeholder="
                editing?.client_secret_set
                  ? t('mcpServers.secretKeep')
                  : t('mcpServers.secretNew')
              "
            />
            <Label for="mcp-scopes">{{ t("mcpServers.oauthScopes") }}</Label>
            <Input id="mcp-scopes" v-model="form.oauth_scopes" placeholder="openid profile" />
          </template>

          <Label for="mcp-identity">{{ t("mcpServers.identityMode") }}</Label>
          <NativeSelect id="mcp-identity" v-model="form.identity_mode">
            <option value="none">{{ t("mcpServers.identity.none") }}</option>
            <option value="jwt">{{ t("mcpServers.identity.jwt") }}</option>
          </NativeSelect>

          <Label for="mcp-tools">{{ t("mcpServers.toolScopes") }}</Label>
          <Textarea
            id="mcp-tools"
            v-model="form.tool_scopes"
            rows="5"
            :placeholder='{"search": ["docs:read"]}'
          />
          <p class="hint">{{ t("mcpServers.toolScopesHint") }}</p>

          <label class="checkbox">
            <Checkbox v-model="form.enabled" />
            {{ t("mcpServers.enabled") }}
          </label>

          <p v-if="formError" class="error">{{ formError }}</p>
        </div>

        <DialogFooter>
          <Button variant="ghost" @click="open = false">{{ t("common.cancel") }}</Button>
          <Button variant="primary" :disabled="!canWrite || submitting" @click="submit">
            {{ t("common.save") }}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>

    <Dialog :open="confirmDelete !== null" @update:open="(value) => !value && (confirmDelete = null)">
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{{ t("mcpServers.deleteTitle") }}</DialogTitle>
          <DialogDescription>
            {{ t("mcpServers.deleteBody", { name: confirmDelete?.name ?? "" }) }}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" @click="confirmDelete = null">{{ t("common.cancel") }}</Button>
          <Button variant="danger" @click="confirmDeleteNow">{{ t("common.delete") }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>
</template>

<style scoped>
.dialog {
  max-width: 40rem;
}
.form {
  display: grid;
  gap: 0.5rem;
}
.hint {
  color: var(--muted);
  font-size: 0.75rem;
  margin: 0 0 0.5rem;
}
.error {
  color: var(--error);
  font-size: 0.8125rem;
}
.checkbox {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.8125rem;
}
.row-actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 0.5rem;
}
.link {
  display: inline-flex;
  align-items: center;
  gap: 0.25rem;
  font-size: 0.8125rem;
}
.mono {
  font-family: var(--font-mono, monospace);
  font-size: 0.8125rem;
}
.receipt {
  color: var(--success);
  font-size: 0.8125rem;
}
</style>
