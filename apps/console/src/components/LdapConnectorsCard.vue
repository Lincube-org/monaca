<script setup lang="ts">
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Checkbox,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Label,
  toast,
} from "@monaca/ui";
import { Plus } from "lucide-vue-next";
import { computed, ref } from "vue";

import { describeError } from "@/api/contract";
import type { CreateLdapConnectorRequest, LdapConnector } from "@/api/types";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import {
  useCreateLdapConnector,
  useDeleteLdapConnector,
  useLdapConnectors,
  useUpdateLdapConnector,
} from "@/queries";

/**
 * LDAP / AD directory connectors (ADR-0008).
 *
 * The API has existed since R3-02 with no console surface at all: an administrator could only
 * configure a directory with curl. This card is that surface, and it shows the one fact the API
 * refuses to give back — the bind password is write-only, so editing leaves it empty and the server
 * keeps the stored secret.
 *
 * A connector owns one email domain. Sign-ins at that domain are decided by the directory alone: if
 * it is down, the sign-in fails rather than falling back to a local password. The card says so,
 * because a misconfigured connector that silently fell back would be worse than no connector.
 */
const canWrite = useCanWrite();

const connectors = useLdapConnectors();
const createConnector = useCreateLdapConnector();
const updateConnector = useUpdateLdapConnector();
const deleteConnector = useDeleteLdapConnector();

const rows = computed(() => connectors.data.value?.items ?? []);

const open = ref(false);
const formError = ref<string | null>(null);
const form = ref<CreateLdapConnectorRequest>(blank());

function blank(): CreateLdapConnectorRequest {
  return {
    connector_id: "",
    display_name: "",
    url: "ldaps://",
    bind_dn: "",
    bind_password: "",
    base_dn: "",
    user_filter: "(mail={email})",
    email_attribute: "mail",
    domain: "",
    use_start_tls: false,
    enabled: true,
  };
}

function openForm(): void {
  form.value = blank();
  formError.value = null;
  open.value = true;
}

const formLooksValid = computed(() => {
  const f = form.value;
  return (
    /^[a-z0-9][a-z0-9-]{1,62}$/.test(f.connector_id.trim()) &&
    f.display_name.trim().length > 0 &&
    /^(ldaps?|ldap\+tls):\/\/[^\s]+$/i.test(f.url.trim()) &&
    f.bind_dn.trim().length > 0 &&
    (f.bind_password ?? "").length > 0 &&
    f.base_dn.trim().length > 0 &&
    f.user_filter.includes("{email}") &&
    /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(f.domain.trim())
  );
});

async function submit(): Promise<void> {
  if (!formLooksValid.value) {
    formError.value = t("tenant.ldap.invalid");
    return;
  }
  formError.value = null;
  try {
    await createConnector.mutateAsync({
      ...form.value,
      connector_id: form.value.connector_id.trim(),
      display_name: form.value.display_name.trim(),
      url: form.value.url.trim(),
      bind_dn: form.value.bind_dn.trim(),
      base_dn: form.value.base_dn.trim(),
      user_filter: form.value.user_filter.trim(),
      email_attribute: form.value.email_attribute.trim(),
      domain: form.value.domain.trim().toLowerCase(),
    });
    open.value = false;
    toast({ title: t("tenant.ldap.added"), variant: "success" });
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

async function toggle(row: LdapConnector): Promise<void> {
  try {
    await updateConnector.mutateAsync({ connector: row.connector_id, body: { enabled: !row.enabled } });
    toast({ title: t("tenant.ldap.updated"), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.ldap.failed"), description: describeError(error).title, variant: "error" });
  }
}

async function remove(row: LdapConnector): Promise<void> {
  try {
    await deleteConnector.mutateAsync(row.connector_id);
    toast({ title: t("tenant.ldap.removed"), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.ldap.failed"), description: describeError(error).title, variant: "error" });
  }
}
</script>

<template>
  <Card>
    <CardHeader class="flex-row items-center justify-between">
      <div>
        <CardTitle>{{ t("tenant.ldap.title") }}</CardTitle>
        <CardDescription>{{ t("tenant.ldap.subtitle") }}</CardDescription>
      </div>
      <div class="flex items-center gap-2">
        <Badge v-if="!canWrite" variant="muted">{{ t("tenant.readOnly") }}</Badge>
        <Button v-else variant="secondary" size="sm" @click="openForm">
          <Plus />
          {{ t("tenant.ldap.add") }}
        </Button>
      </div>
    </CardHeader>
    <CardContent>
      <QueryBoundary
        :loading="connectors.isPending.value"
        :error="connectors.error.value"
        :on-retry="() => connectors.refetch()"
      >
        <p v-if="rows.length === 0" class="m-0 text-[12.5px] text-ink-faint">
          {{ t("tenant.ldap.empty") }}
        </p>
        <ul v-else class="m-0 flex list-none flex-col gap-4 p-0">
          <li v-for="row in rows" :key="row.connector_id" class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <p class="m-0 flex items-center gap-2 text-[13px] font-medium text-ink">
                {{ row.display_name }}
                <Badge :variant="row.enabled ? 'allow' : 'muted'">
                  {{ row.enabled ? t("tenant.ldap.enabled") : t("tenant.ldap.disabled") }}
                </Badge>
              </p>
              <p class="mono-data m-0 break-all text-[11.5px] text-ink-faint">
                {{ row.url }} · {{ row.base_dn }}
              </p>
              <p class="m-0 break-all text-[11.5px] text-ink-faint">
                {{ t("tenant.ldap.owns", { domain: row.domain, filter: row.user_filter }) }}
              </p>
            </div>
            <div class="flex shrink-0 items-center gap-2">
              <Button
                v-if="canWrite"
                variant="ghost"
                size="sm"
                :disabled="updateConnector.isPending.value"
                @click="toggle(row)"
              >
                {{ row.enabled ? t("tenant.ldap.disable") : t("tenant.ldap.enable") }}
              </Button>
              <Button
                v-if="canWrite"
                variant="ghost"
                size="sm"
                class="text-ink-muted hover:text-deny"
                :disabled="deleteConnector.isPending.value"
                @click="remove(row)"
              >
                {{ t("tenant.ldap.remove") }}
              </Button>
            </div>
          </li>
        </ul>
      </QueryBoundary>

      <p class="m-0 mt-3 text-[11.5px] leading-snug text-ink-faint">{{ t("tenant.ldap.failClosed") }}</p>
    </CardContent>
  </Card>

  <Dialog v-model:open="open">
    <DialogContent class="max-w-lg">
      <DialogHeader>
        <DialogTitle>{{ t("tenant.ldap.add") }}</DialogTitle>
        <DialogDescription>{{ t("tenant.ldap.addHint") }}</DialogDescription>
      </DialogHeader>

      <form class="flex max-h-[60vh] flex-col gap-3 overflow-y-auto pr-1" @submit.prevent="submit">
        <div class="flex flex-col gap-1.5">
          <Label for="ldap-id">{{ t("tenant.ldap.id") }}</Label>
          <Input id="ldap-id" v-model="form.connector_id" placeholder="corp-ldap" autocomplete="off" spellcheck="false" />
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="ldap-name">{{ t("tenant.ldap.name") }}</Label>
          <Input id="ldap-name" v-model="form.display_name" placeholder="Corporate directory" />
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="ldap-url">{{ t("tenant.ldap.url") }}</Label>
          <Input id="ldap-url" v-model="form.url" placeholder="ldaps://ldap.example.com:636" spellcheck="false" />
        </div>
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div class="flex flex-col gap-1.5">
            <Label for="ldap-bind">{{ t("tenant.ldap.bindDn") }}</Label>
            <Input id="ldap-bind" v-model="form.bind_dn" placeholder="cn=service,dc=example,dc=com" spellcheck="false" />
          </div>
          <div class="flex flex-col gap-1.5">
            <Label for="ldap-secret">{{ t("tenant.ldap.bindPassword") }}</Label>
            <Input id="ldap-secret" v-model="form.bind_password" type="password" autocomplete="new-password" />
          </div>
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="ldap-base">{{ t("tenant.ldap.baseDn") }}</Label>
          <Input id="ldap-base" v-model="form.base_dn" placeholder="ou=people,dc=example,dc=com" spellcheck="false" />
        </div>
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div class="flex flex-col gap-1.5">
            <Label for="ldap-filter">{{ t("tenant.ldap.filter") }}</Label>
            <Input id="ldap-filter" v-model="form.user_filter" spellcheck="false" />
            <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.ldap.filterHint") }}</p>
          </div>
          <div class="flex flex-col gap-1.5">
            <Label for="ldap-domain">{{ t("tenant.ldap.domain") }}</Label>
            <Input id="ldap-domain" v-model="form.domain" placeholder="example.com" spellcheck="false" />
            <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.ldap.domainHint") }}</p>
          </div>
        </div>

        <label class="flex items-center gap-2 text-[12.5px] text-ink-muted">
          <Checkbox v-model="form.use_start_tls" />
          {{ t("tenant.ldap.startTls") }}
        </label>

        <p v-if="formError" class="m-0 text-[12.5px] text-deny">{{ formError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="open = false">{{ t("tenant.domains.cancel") }}</Button>
          <Button variant="primary" type="submit" :disabled="createConnector.isPending.value">
            {{ createConnector.isPending.value ? t("tenant.ldap.adding") : t("tenant.ldap.addAction") }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
