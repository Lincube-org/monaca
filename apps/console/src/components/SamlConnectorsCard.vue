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
  Textarea,
  toast,
} from "@monaca/ui";
import { Copy, Plus } from "lucide-vue-next";
import { computed, ref } from "vue";

import { describeError } from "@/api/contract";
import type { SamlConnector } from "@/api/types";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import { useCreateSamlConnector, useDeleteSamlConnector, useSamlConnectors } from "@/queries";

/**
 * SAML 2.0 identity providers.
 *
 * SAML was implemented and verified end to end (a synthetic IdP, a signed assertion, a session) while
 * this console had no way to configure one — the OIDC page next to it did. The card closes that gap.
 *
 * The form is mostly one field: the IdP's metadata document, pasted. Everything else the IdP needs
 * from us — the ACS URL and the SP metadata — is derived by the server and shown back on the row,
 * because "which ACS did I register at the IdP" is the first question when a SAML sign-in fails.
 */
const canWrite = useCanWrite();

const connectors = useSamlConnectors();
const createConnector = useCreateSamlConnector();
const deleteConnector = useDeleteSamlConnector();

const rows = computed(() => connectors.data.value?.items ?? []);

const open = ref(false);
const formError = ref<string | null>(null);
const id = ref("");
const displayName = ref("");
const domains = ref("");
const metadata = ref("");
const acceptEncrypted = ref(false);

const domainList = computed(() =>
  domains.value
    .split(/[\s,]+/)
    .map((value) => value.trim().toLowerCase())
    .filter((value) => value.length > 0),
);

const looksValid = computed(
  () =>
    /^[a-z0-9][a-z0-9-]{1,62}$/.test(id.value.trim()) &&
    displayName.value.trim().length > 0 &&
    metadata.value.includes("EntityDescriptor") &&
    domainList.value.length > 0,
);

function openForm(): void {
  id.value = "";
  displayName.value = "";
  domains.value = "";
  metadata.value = "";
  acceptEncrypted.value = false;
  formError.value = null;
  open.value = true;
}

async function submit(): Promise<void> {
  if (!looksValid.value) {
    formError.value = t("tenant.saml.invalid");
    return;
  }
  formError.value = null;
  try {
    await createConnector.mutateAsync({
      connector_id: id.value.trim(),
      display_name: displayName.value.trim(),
      metadata_xml: metadata.value.trim(),
      email_domains: domainList.value,
      accept_encrypted_assertions: acceptEncrypted.value,
    });
    open.value = false;
    toast({ title: t("tenant.saml.added"), variant: "success" });
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

async function remove(row: SamlConnector): Promise<void> {
  try {
    await deleteConnector.mutateAsync(row.connector_id);
    toast({ title: t("tenant.saml.removed"), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.saml.failed"), description: describeError(error).title, variant: "error" });
  }
}

async function copy(value: string, what: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(value);
    toast({ title: t("tenant.saml.copied", { what }), variant: "success" });
  } catch {
    toast({ title: t("tenant.apiKeys.failed"), variant: "error" });
  }
}
</script>

<template>
  <Card>
    <CardHeader class="flex-row items-center justify-between">
      <div>
        <CardTitle>{{ t("tenant.saml.title") }}</CardTitle>
        <CardDescription>{{ t("tenant.saml.subtitle") }}</CardDescription>
      </div>
      <div class="flex items-center gap-2">
        <Badge v-if="!canWrite" variant="muted">{{ t("tenant.readOnly") }}</Badge>
        <Button v-else variant="secondary" size="sm" @click="openForm">
          <Plus />
          {{ t("tenant.saml.add") }}
        </Button>
      </div>
    </CardHeader>
    <CardContent>
      <QueryBoundary
        :loading="connectors.isPending.value"
        :error="connectors.error.value"
        :on-retry="() => connectors.refetch()"
      >
        <p v-if="rows.length === 0" class="m-0 text-[12.5px] text-ink-faint">{{ t("tenant.saml.empty") }}</p>
        <ul v-else class="m-0 flex list-none flex-col gap-5 p-0">
          <li v-for="row in rows" :key="row.connector_id" class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <p class="m-0 flex flex-wrap items-center gap-2 text-[13px] font-medium text-ink">
                {{ row.display_name }}
                <Badge :variant="row.enabled ? 'allow' : 'muted'">{{ row.connector_id }}</Badge>
                <Badge v-if="row.accept_encrypted_assertions" variant="warn">
                  {{ t("tenant.saml.encryptedOn") }}
                </Badge>
              </p>
              <p class="mono-data m-0 break-all text-[11.5px] text-ink-faint">{{ row.entity_id }}</p>
              <p class="m-0 break-all text-[11.5px] text-ink-faint">
                {{ t("tenant.saml.owns", { domains: row.email_domains.join(", ") }) }}
              </p>
              <div class="mt-1 flex flex-col gap-0.5">
                <span class="flex items-center gap-1">
                  <span class="mono-data truncate text-[11px] text-ink-muted">ACS {{ row.acs_url }}</span>
                  <Button variant="ghost" size="xs" @click="copy(row.acs_url, t('tenant.saml.acs'))">
                    <Copy />
                  </Button>
                </span>
                <span class="flex items-center gap-1">
                  <span class="mono-data truncate text-[11px] text-ink-muted">SP {{ row.sp_metadata_url }}</span>
                  <Button variant="ghost" size="xs" @click="copy(row.sp_metadata_url, t('tenant.saml.spMetadata'))">
                    <Copy />
                  </Button>
                </span>
              </div>
            </div>
            <Button
              v-if="canWrite"
              variant="ghost"
              size="sm"
              class="shrink-0 text-ink-muted hover:text-deny"
              :disabled="deleteConnector.isPending.value"
              @click="remove(row)"
            >
              {{ t("tenant.saml.remove") }}
            </Button>
          </li>
        </ul>
      </QueryBoundary>
    </CardContent>
  </Card>

  <Dialog v-model:open="open">
    <DialogContent class="max-w-lg">
      <DialogHeader>
        <DialogTitle>{{ t("tenant.saml.add") }}</DialogTitle>
        <DialogDescription>{{ t("tenant.saml.addHint") }}</DialogDescription>
      </DialogHeader>

      <form class="flex max-h-[62vh] flex-col gap-3 overflow-y-auto pr-1" @submit.prevent="submit">
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div class="flex flex-col gap-1.5">
            <Label for="saml-id">{{ t("tenant.saml.id") }}</Label>
            <Input id="saml-id" v-model="id" placeholder="okta" autocomplete="off" spellcheck="false" />
          </div>
          <div class="flex flex-col gap-1.5">
            <Label for="saml-name">{{ t("tenant.saml.name") }}</Label>
            <Input id="saml-name" v-model="displayName" placeholder="Okta" />
          </div>
        </div>

        <div class="flex flex-col gap-1.5">
          <Label for="saml-domains">{{ t("tenant.saml.domains") }}</Label>
          <Input id="saml-domains" v-model="domains" placeholder="example.com" spellcheck="false" />
          <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.saml.domainsHint") }}</p>
        </div>

        <div class="flex flex-col gap-1.5">
          <Label for="saml-metadata">{{ t("tenant.saml.metadata") }}</Label>
          <Textarea id="saml-metadata" v-model="metadata" rows="6" spellcheck="false" class="mono-data" />
          <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.saml.metadataHint") }}</p>
        </div>

        <label class="flex items-start gap-2 text-[12.5px] text-ink-muted">
          <Checkbox v-model="acceptEncrypted" />
          <span>{{ t("tenant.saml.encrypted") }}</span>
        </label>

        <p v-if="formError" class="m-0 text-[12.5px] text-deny">{{ formError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="open = false">{{ t("tenant.domains.cancel") }}</Button>
          <Button variant="primary" type="submit" :disabled="createConnector.isPending.value">
            {{ createConnector.isPending.value ? t("tenant.saml.adding") : t("tenant.saml.addAction") }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
