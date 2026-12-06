<script setup lang="ts">
import {
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Label,
  ScopeBadge,
  toast,
} from "@monaca/ui";
import { Plus, RefreshCw } from "lucide-vue-next";
import { computed, ref, watch } from "vue";

import { describeError } from "@/api/contract";
import type { TenantRole } from "@/api/types";
import DataView from "@/components/DataView.vue";
import type { DataColumn } from "@/components/data-view";
import PageHeader from "@/components/PageHeader.vue";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import {
  useCreateTenantRole,
  useDeleteTenantRole,
  useSession,
  useTenantRoles,
  useUpdateTenantRole,
} from "@/queries";
import { useUiStore } from "@/stores/ui";

/**
 * Tenant roles — permission sets that apply in every organization (§6.2).
 *
 * The table is the definition only: who holds a role is managed from the Users page, because the
 * directory row is what carries an account's roles. Editing replaces the permission set; deleting
 * one drops every assignment and revokes its scopes on the holder's next request.
 */
const ui = useUiStore();
const canWrite = useCanWrite();
const session = useSession();
const canAdmin = computed(() => session.data.value?.management === "full");

const roles = useTenantRoles();
const createRole = useCreateTenantRole();
const updateRole = useUpdateTenantRole();
const deleteRole = useDeleteTenantRole();

const rows = computed(() => roles.data.value?.items ?? []);

// --- Create -------------------------------------------------------------------------------------

const createOpen = ref(false);
const name = ref("");
const descriptionText = ref("");
const permissionsText = ref("");
const formError = ref<string | null>(null);

const permissionsLookValid = computed(() =>
  splitPermissions(permissionsText.value).every((permission) =>
    /^[a-z][a-z0-9_.-]*(:[a-z][a-z0-9_.-]*)*$/.test(permission),
  ),
);

function splitPermissions(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((permission) => permission.trim())
    .filter((permission) => permission.length > 0);
}

watch([name, descriptionText, permissionsText], () => (formError.value = null));

function openCreate(): void {
  name.value = "";
  descriptionText.value = "";
  permissionsText.value = "";
  formError.value = null;
  createOpen.value = true;
}

// --- Edit ---------------------------------------------------------------------------------------

const editOpen = ref(false);
const editTarget = ref<TenantRole | null>(null);
const editName = ref("");
const editDescription = ref("");
const editPermissions = ref("");
const editError = ref<string | null>(null);

function openEdit(role: TenantRole): void {
  editTarget.value = role;
  editName.value = role.name;
  editDescription.value = role.description;
  editPermissions.value = role.permissions.join(" ");
  editError.value = null;
  editOpen.value = true;
}

async function submitEdit(): Promise<void> {
  const target = editTarget.value;
  if (!target) return;
  if (editName.value.trim().length === 0) {
    editError.value = t("tenantRoles.invalidName");
    return;
  }
  if (!permissionsLookValid.value) {
    editError.value = t("tenantRoles.invalidPermissions");
    return;
  }
  editError.value = null;
  try {
    await updateRole.mutateAsync({
      roleId: target.id,
      body: {
        name: editName.value.trim(),
        description: editDescription.value.trim(),
        permissions: splitPermissions(editPermissions.value),
      },
    });
    editOpen.value = false;
    toast({
      title: t("tenantRoles.updatedToast"),
      description: t("tenantRoles.updatedDescription", { name: editName.value.trim() }),
      variant: "success",
    });
  } catch (error) {
    editError.value = describeError(error).title;
  }
}

async function submit(): Promise<void> {
  if (name.value.trim().length === 0) {
    formError.value = t("tenantRoles.invalidName");
    return;
  }
  if (!permissionsLookValid.value) {
    formError.value = t("tenantRoles.invalidPermissions");
    return;
  }
  formError.value = null;

  try {
    const created = await createRole.mutateAsync({
      name: name.value.trim(),
      description: descriptionText.value.trim(),
      permissions: splitPermissions(permissionsText.value),
    });
    toast({
      title: t("tenantRoles.createdToast"),
      description: t("tenantRoles.createdDescription", { name: created.name }),
      variant: "success",
    });
    createOpen.value = false;
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

// --- Delete -------------------------------------------------------------------------------------

const deleteOpen = ref(false);
const deleteTarget = ref<TenantRole | null>(null);
const deleteError = ref<string | null>(null);

function openDelete(role: TenantRole): void {
  deleteTarget.value = role;
  deleteError.value = null;
  deleteOpen.value = true;
}

async function confirmDelete(): Promise<void> {
  const target = deleteTarget.value;
  if (!target) return;
  deleteError.value = null;
  try {
    await deleteRole.mutateAsync({ roleId: target.id });
    deleteOpen.value = false;
    toast({
      title: t("tenantRoles.deletedToast"),
      description: t("tenantRoles.deletedDescription", { name: target.name }),
      variant: "success",
    });
  } catch (error) {
    deleteError.value = describeError(error).title;
  }
}

function formatDate(at: string): string {
  const parsed = new Date(at);
  return Number.isNaN(parsed.getTime()) ? at : parsed.toISOString().slice(0, 10);
}
const columns: DataColumn[] = [
  { key: "name", label: t("tenantRoles.name"), primary: true, cellClass: "max-w-[300px]" },
  { key: "permissions", label: t("tenantRoles.permissions") },
  { key: "created", label: t("tenantRoles.created") },
  { key: "actions", label: "", cards: false },
];
</script>

<template>
  <div class="flex flex-col gap-5">
    <PageHeader
      :title="t('tenantRoles.title')"
      :subtitle="t('tenantRoles.subtitle', { tenant: ui.tenant })"
      :stats="[t('tenantRoles.count', { count: rows.length })]"
    >
      <template #actions>
        <Button variant="ghost" size="sm" @click="roles.refetch()">
          <RefreshCw :class="roles.isFetching.value ? 'animate-spin' : ''" />
          {{ t('common.refresh') }}
        </Button>
        <Button variant="primary" size="sm" :disabled="!canWrite || !canAdmin" @click="openCreate">
          <Plus />
          {{ t('tenantRoles.create') }}
        </Button>
      </template>
    </PageHeader>

    <QueryBoundary
      :loading="roles.isPending.value"
      :error="roles.error.value"
      :empty="rows.length === 0"
      :empty-title="t('tenantRoles.empty')"
      :empty-hint="t('tenantRoles.emptyHint')"
      :on-retry="() => roles.refetch()"
    >
      <template #empty-action>
        <Button variant="primary" size="sm" class="mt-2" @click="openCreate">
          <Plus />
          {{ t('tenantRoles.create') }}
        </Button>
      </template>

      <DataView :columns="columns" :rows="rows" row-key="id" storage-key="tenant-roles">
        <template #cell-name="{ row: role }">
          <span class="block truncate font-medium text-ink">{{ role.name }}</span>
          <span class="mt-0.5 block truncate text-[11.5px] text-ink-faint">{{ role.description || t('tenantRoles.noDescription') }}</span>
        </template>
        <template #cell-permissions="{ row: role }">
          <span v-if="role.permissions.length > 0" class="flex flex-wrap gap-1">
            <ScopeBadge v-for="permission in role.permissions" :key="permission" :scope="permission" />
          </span>
          <span v-else class="text-[11.5px] text-ink-faint">{{ t('tenantRoles.noPermissions') }}</span>
        </template>
        <template #cell-created="{ row: role }">
          <span class="mono-data whitespace-nowrap text-[11.5px] text-ink-faint">{{ formatDate(role.created_at) }}</span>
        </template>
        <template #cell-actions="{ row: role }">
          <div class="flex flex-wrap justify-end gap-1.5">
            <Button variant="secondary" size="xs" :disabled="!canAdmin" @click="openEdit(role)">{{ t('common.edit') }}</Button>
            <Button variant="secondary" size="xs" class="text-ink-muted hover:text-deny" :disabled="!canAdmin || deleteRole.isPending.value" @click="openDelete(role)">{{ t('tenantRoles.delete') }}</Button>
          </div>
        </template>
        <template #card-actions="{ row: role }">
          <Button variant="secondary" size="xs" :disabled="!canAdmin" @click="openEdit(role)">{{ t('common.edit') }}</Button>
          <Button variant="secondary" size="xs" class="text-ink-muted hover:text-deny" :disabled="!canAdmin" @click="openDelete(role)">{{ t('tenantRoles.delete') }}</Button>
        </template>
      </DataView>
    </QueryBoundary>

    <Dialog v-model:open="createOpen">
      <DialogContent class="max-w-[460px]">
        <DialogHeader>
          <DialogTitle>{{ t('tenantRoles.createTitle') }}</DialogTitle>
          <DialogDescription>{{ t('tenantRoles.createDescription') }}</DialogDescription>
        </DialogHeader>

        <form class="flex flex-col gap-3.5" @submit.prevent="submit">
          <div class="flex flex-col gap-1.5">
            <Label for="tenant-role-name">{{ t('tenantRoles.nameField') }}</Label>
            <Input
              id="tenant-role-name"
              v-model="name"
              placeholder="viewer"
              autocomplete="off"
              spellcheck="false"
            />
            <p class="text-[11.5px] leading-snug text-ink-faint">{{ t('tenantRoles.nameHint') }}</p>
          </div>

          <div class="flex flex-col gap-1.5">
            <Label for="tenant-role-description">{{ t('tenantRoles.descriptionField') }}</Label>
            <Input
              id="tenant-role-description"
              v-model="descriptionText"
              placeholder="Read-only access to the tenant's tools."
              autocomplete="off"
            />
            <p class="text-[11.5px] leading-snug text-ink-faint">{{ t('tenantRoles.descriptionHint') }}</p>
          </div>

          <div class="flex flex-col gap-1.5">
            <Label for="tenant-role-permissions">{{ t('tenantRoles.permissionsField') }}</Label>
            <Input
              id="tenant-role-permissions"
              v-model="permissionsText"
              :invalid="permissionsText.length > 0 && !permissionsLookValid"
              placeholder="tools:read tools:write"
              autocomplete="off"
              spellcheck="false"
            />
            <p class="text-[11.5px] leading-snug text-ink-faint">{{ t('tenantRoles.permissionsHint') }}</p>
          </div>

          <p v-if="formError" class="text-[12.5px] text-deny">{{ formError }}</p>

          <DialogFooter>
            <Button variant="ghost" type="button" @click="createOpen = false">{{ t('common.cancel') }}</Button>
            <Button variant="primary" type="submit" :disabled="createRole.isPending.value">
              {{ createRole.isPending.value ? t('common.saving') : t('tenantRoles.create') }}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>

    <Dialog v-model:open="editOpen">
      <DialogContent class="max-w-[460px]">
        <DialogHeader>
          <DialogTitle>{{ t('tenantRoles.editTitle', { name: editTarget?.name ?? '' }) }}</DialogTitle>
          <DialogDescription>{{ t('tenantRoles.createDescription') }}</DialogDescription>
        </DialogHeader>

        <form class="flex flex-col gap-3.5" @submit.prevent="submitEdit">
          <div class="flex flex-col gap-1.5">
            <Label for="tenant-role-edit-name">{{ t('tenantRoles.nameField') }}</Label>
            <Input id="tenant-role-edit-name" v-model="editName" autocomplete="off" spellcheck="false" />
          </div>
          <div class="flex flex-col gap-1.5">
            <Label for="tenant-role-edit-description">{{ t('tenantRoles.descriptionField') }}</Label>
            <Input id="tenant-role-edit-description" v-model="editDescription" autocomplete="off" />
          </div>
          <div class="flex flex-col gap-1.5">
            <Label for="tenant-role-edit-permissions">{{ t('tenantRoles.permissionsField') }}</Label>
            <Input
              id="tenant-role-edit-permissions"
              v-model="editPermissions"
              :invalid="editPermissions.length > 0 && !permissionsLookValid"
              autocomplete="off"
              spellcheck="false"
            />
            <p class="text-[11.5px] leading-snug text-ink-faint">
              {{ t('tenantRoles.permissionsHint') }}
            </p>
          </div>
          <p v-if="editError" class="text-[12.5px] text-deny">{{ editError }}</p>
          <DialogFooter>
            <Button variant="ghost" type="button" @click="editOpen = false">{{ t('common.cancel') }}</Button>
            <Button variant="primary" type="submit" :disabled="!canAdmin || updateRole.isPending.value">
              {{ updateRole.isPending.value ? t('common.saving') : t('common.save') }}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>

    <Dialog v-model:open="deleteOpen">
      <DialogContent class="max-w-[440px]">
        <DialogHeader>
          <DialogTitle>{{ t('tenantRoles.deleteTitle', { name: deleteTarget?.name ?? '' }) }}</DialogTitle>
          <DialogDescription>{{ t('tenantRoles.deleteDescription') }}</DialogDescription>
        </DialogHeader>

        <p v-if="deleteError" class="text-[12.5px] text-deny">{{ deleteError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="deleteOpen = false">{{ t('common.cancel') }}</Button>
          <Button variant="danger" type="button" :disabled="deleteRole.isPending.value" @click="confirmDelete">
            {{ deleteRole.isPending.value ? t('common.saving') : t('tenantRoles.delete') }}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>
</template>
