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
  NativeSelect,
  toast,
} from "@monaca/ui";
import { Plus, RefreshCw, UsersRound } from "lucide-vue-next";
import { computed, ref, watch } from "vue";

import { describeError } from "@/api/contract";
import type { Group } from "@/api/types";
import DataView from "@/components/DataView.vue";
import type { DataColumn } from "@/components/data-view";
import PageHeader from "@/components/PageHeader.vue";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import {
  useAddGroupMember,
  useBindGroupRole,
  useCreateGroup,
  useDeleteGroup,
  useGroupMembers,
  useGroups,
  useOrgRoles,
  useRemoveGroupMember,
  useUnbindGroupRole,
} from "@/queries";
import { useUiStore } from "@/stores/ui";

/**
 * Groups — ADR-0006.
 *
 * A group is a named set of organisation members that holds organisation roles. It is a *union*
 * with the roles assigned to an account directly: joining a group never takes a scope away, and
 * leaving it never restores one that was assigned by hand.
 *
 * Membership is account ids because that is what the route carries; the page does not pretend to
 * resolve them into names it has not read. Role bindings are write-only in the API today, so the
 * bind/unbind controls act on the selected organisation role and the copy says so rather than
 * showing a list the server cannot answer.
 */
const ui = useUiStore();
const canWrite = useCanWrite();
const org = computed(() => ui.org);

const groups = useGroups(org);
const createGroup = useCreateGroup();
const deleteGroup = useDeleteGroup();
const orgRoles = useOrgRoles(org);

const rows = computed(() => groups.data.value?.items ?? []);

// --- create -------------------------------------------------------------------------------------

const formOpen = ref(false);
const name = ref("");
const displayName = ref("");
const formError = ref<string | null>(null);

const nameLooksValid = computed(() => {
  const trimmed = name.value.trim();
  return trimmed.length > 0 && [...trimmed].length <= 80;
});

watch([name, displayName], () => (formError.value = null));

function openCreate(): void {
  name.value = "";
  displayName.value = "";
  formError.value = null;
  formOpen.value = true;
}

async function submit(): Promise<void> {
  if (!nameLooksValid.value) {
    formError.value = t("groups.invalidName");
    return;
  }
  formError.value = null;
  try {
    const created = await createGroup.mutateAsync({
      org: org.value,
      body: { name: name.value.trim(), display_name: displayName.value.trim() },
    });
    formOpen.value = false;
    toast({
      title: t("groups.createdToast"),
      description: t("groups.createdDescription", { name: created.name }),
      variant: "success",
    });
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

// --- delete -------------------------------------------------------------------------------------

const deleteOpen = ref(false);
const deleteTarget = ref<Group | null>(null);
const deleteError = ref<string | null>(null);

function openDelete(group: Group): void {
  deleteTarget.value = group;
  deleteError.value = null;
  deleteOpen.value = true;
}

async function confirmDelete(): Promise<void> {
  const target = deleteTarget.value;
  if (!target) return;
  deleteError.value = null;
  try {
    await deleteGroup.mutateAsync({ org: org.value, groupId: target.id });
    deleteOpen.value = false;
    toast({
      title: t("groups.deletedToast"),
      description: t("groups.deletedDescription", { name: target.name }),
      variant: "success",
    });
  } catch (error) {
    deleteError.value = describeError(error).title;
  }
}

// --- members ------------------------------------------------------------------------------------

const membersOpen = ref(false);
const membersTarget = ref<Group | null>(null);
const memberInput = ref("");
const memberError = ref<string | null>(null);

const membersQuery = useGroupMembers(org, () => membersTarget.value?.id ?? null);
const addMember = useAddGroupMember();
const removeMember = useRemoveGroupMember();

const members = computed(() => membersQuery.data.value?.items ?? []);

function openMembers(group: Group): void {
  membersTarget.value = group;
  memberInput.value = "";
  memberError.value = null;
  membersOpen.value = true;
}

async function submitMember(): Promise<void> {
  const target = membersTarget.value;
  const accountId = memberInput.value.trim();
  if (!target) return;
  if (accountId.length === 0) {
    memberError.value = t("groups.memberRequired");
    return;
  }
  memberError.value = null;
  try {
    await addMember.mutateAsync({ org: org.value, groupId: target.id, accountId });
    memberInput.value = "";
  } catch (error) {
    memberError.value = describeError(error).title;
  }
}

async function dropMember(accountId: string): Promise<void> {
  const target = membersTarget.value;
  if (!target) return;
  memberError.value = null;
  try {
    await removeMember.mutateAsync({ org: org.value, groupId: target.id, accountId });
  } catch (error) {
    memberError.value = describeError(error).title;
  }
}

// --- role bindings ------------------------------------------------------------------------------

const roleId = ref("");
const roleError = ref<string | null>(null);
const bindRole = useBindGroupRole();
const unbindRole = useUnbindGroupRole();

const roleChoices = computed(() => orgRoles.data.value?.items ?? []);

watch(roleId, () => (roleError.value = null));

/** Bind the selected organisation role to the group currently open. */
async function submitBind(): Promise<void> {
  const target = membersTarget.value;
  if (!target || roleId.value.trim().length === 0) {
    roleError.value = t("groups.roleRequired");
    return;
  }
  roleError.value = null;
  try {
    await bindRole.mutateAsync({ org: org.value, groupId: target.id, roleId: roleId.value.trim() });
    toast({ title: t("groups.roleBoundToast"), variant: "success" });
  } catch (error) {
    roleError.value = describeError(error).title;
  }
}

/** Unbind the selected organisation role; the server answers `204` even when it was not bound. */
async function submitUnbind(): Promise<void> {
  const target = membersTarget.value;
  if (!target || roleId.value.trim().length === 0) {
    roleError.value = t("groups.roleRequired");
    return;
  }
  roleError.value = null;
  try {
    await unbindRole.mutateAsync({ org: org.value, groupId: target.id, roleId: roleId.value.trim() });
    toast({ title: t("groups.roleUnboundToast"), variant: "success" });
  } catch (error) {
    roleError.value = describeError(error).title;
  }
}

// --- table --------------------------------------------------------------------------------------

function formatDate(at: string): string {
  const parsed = new Date(at);
  return Number.isNaN(parsed.getTime()) ? at : parsed.toISOString().slice(0, 10);
}

const columns: DataColumn[] = [
  { key: "name", label: t("groups.name"), primary: true, cellClass: "max-w-[240px]" },
  { key: "displayName", label: t("groups.displayName"), cellClass: "max-w-[220px]" },
  { key: "created", label: t("groups.created") },
  { key: "actions", label: "", cards: false },
];
</script>

<template>
  <div class="flex flex-col gap-5">
    <PageHeader
      :title="t('groups.title')"
      :subtitle="t('groups.subtitle', { org: org })"
      :stats="[t('groups.count', { count: rows.length })]"
    >
      <template #actions>
        <Button variant="ghost" size="sm" @click="groups.refetch()">
          <RefreshCw :class="groups.isFetching.value ? 'animate-spin' : ''" />
          {{ t('common.refresh') }}
        </Button>
        <Button :disabled="!canWrite" variant="primary" size="sm" @click="openCreate">
          <Plus />
          {{ t('groups.create') }}
        </Button>
      </template>
    </PageHeader>

    <QueryBoundary
      :loading="groups.isPending.value"
      :error="groups.error.value"
      :empty="rows.length === 0"
      :empty-title="t('groups.empty')"
      :empty-hint="t('groups.emptyHint')"
      :on-retry="() => groups.refetch()"
    >
      <template #empty-action>
        <Button variant="primary" size="sm" class="mt-2" @click="openCreate">
          <Plus />
          {{ t('groups.create') }}
        </Button>
      </template>

      <DataView :columns="columns" :rows="rows" row-key="id" storage-key="groups">
        <template #cell-name="{ row: group }">
          <span class="truncate font-medium text-ink">{{ group.name }}</span>
          <span class="mono-data mt-0.5 block truncate text-[11px] text-ink-faint">{{ group.id }}</span>
        </template>
        <template #cell-displayName="{ row: group }">
          <span v-if="group.display_name" class="text-[12px] text-ink-muted">{{ group.display_name }}</span>
          <span v-else class="text-[11.5px] text-ink-faint">{{ t('groups.noDisplayName') }}</span>
        </template>
        <template #cell-created="{ row: group }">
          <span class="mono-data whitespace-nowrap text-[11.5px] text-ink-faint">{{ formatDate(group.created_at) }}</span>
        </template>
        <template #cell-actions="{ row: group }">
          <div class="flex flex-wrap justify-end gap-1.5">
            <Button variant="secondary" size="xs" @click="openMembers(group)">{{ t('groups.members') }}</Button>
            <Button variant="secondary" size="xs" class="text-ink-muted hover:text-deny" :disabled="!canWrite || deleteGroup.isPending.value" @click="openDelete(group)">{{ t('groups.delete') }}</Button>
          </div>
        </template>
        <template #card-actions="{ row: group }">
          <div class="flex flex-wrap justify-end gap-1.5">
            <Button variant="secondary" size="xs" @click="openMembers(group)">{{ t('groups.members') }}</Button>
            <Button variant="secondary" size="xs" class="text-ink-muted hover:text-deny" :disabled="!canWrite || deleteGroup.isPending.value" @click="openDelete(group)">{{ t('groups.delete') }}</Button>
          </div>
        </template>
      </DataView>
    </QueryBoundary>

    <Dialog v-model:open="formOpen">
      <DialogContent class="max-w-[440px]">
        <DialogHeader>
          <DialogTitle>{{ t('groups.createTitle') }}</DialogTitle>
          <DialogDescription>{{ t('groups.createDescription', { org }) }}</DialogDescription>
        </DialogHeader>

        <form class="flex flex-col gap-3" @submit.prevent="submit">
          <div class="flex flex-col gap-1.5">
            <Label for="group-name">{{ t('groups.nameField') }}</Label>
            <Input
              id="group-name"
              v-model="name"
              :invalid="name.length > 0 && !nameLooksValid"
              placeholder="platform-team"
              autocomplete="off"
              spellcheck="false"
            />
            <p class="text-[11.5px] leading-snug text-ink-faint">{{ t('groups.nameHint') }}</p>
          </div>
          <div class="flex flex-col gap-1.5">
            <Label for="group-display-name">{{ t('groups.displayNameField') }}</Label>
            <Input id="group-display-name" v-model="displayName" autocomplete="off" />
            <p class="text-[11.5px] leading-snug text-ink-faint">{{ t('groups.displayNameHint') }}</p>
          </div>

          <p v-if="formError" class="text-[12.5px] text-deny">{{ formError }}</p>

          <DialogFooter>
            <Button variant="ghost" type="button" @click="formOpen = false">{{ t('common.cancel') }}</Button>
            <Button variant="primary" type="submit" :disabled="createGroup.isPending.value">
              {{ createGroup.isPending.value ? t('common.saving') : t('groups.create') }}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>

    <Dialog v-model:open="membersOpen">
      <DialogContent class="max-w-[560px]">
        <DialogHeader>
          <DialogTitle>{{ t('groups.membersTitle', { name: membersTarget?.name ?? '' }) }}</DialogTitle>
          <DialogDescription>{{ t('groups.membersDescription') }}</DialogDescription>
        </DialogHeader>

        <div class="flex max-h-[60vh] flex-col gap-4 overflow-y-auto pr-0.5">
          <div class="flex flex-col gap-2">
            <span class="flex items-center gap-1.5 text-[12px] font-medium text-ink">
              <UsersRound class="size-3.5" aria-hidden="true" />
              {{ t('groups.memberCount', { count: members.length }) }}
            </span>
            <ul v-if="members.length > 0" class="flex flex-col gap-1.5">
              <li
                v-for="accountId in members"
                :key="accountId"
                class="flex items-center justify-between gap-2 rounded-lg border border-rule bg-surface-muted px-2.5 py-1.5"
              >
                <span class="mono-data min-w-0 truncate text-[11.5px] text-ink-muted">{{ accountId }}</span>
                <Button
                  variant="ghost"
                  size="xs"
                  type="button"
                  :disabled="!canWrite || removeMember.isPending.value"
                  @click="dropMember(accountId)"
                >
                  {{ t('groups.removeMember') }}
                </Button>
              </li>
            </ul>
            <p v-else class="text-[12px] leading-snug text-ink-faint">{{ t('groups.noMembers') }}</p>

            <div v-if="canWrite" class="flex items-end gap-2">
              <div class="flex flex-1 flex-col gap-1.5">
                <Label for="group-member">{{ t('groups.memberAccountId') }}</Label>
                <Input
                  id="group-member"
                  v-model="memberInput"
                  placeholder="acc_…"
                  autocomplete="off"
                  spellcheck="false"
                  class="mono-data"
                  @keyup.enter.prevent="submitMember"
                />
              </div>
              <Button variant="secondary" size="sm" type="button" :disabled="addMember.isPending.value" @click="submitMember">
                <Plus />
                {{ t('groups.addMember') }}
              </Button>
            </div>
            <p v-if="memberError" class="text-[12.5px] text-deny">{{ memberError }}</p>
          </div>

          <div v-if="canWrite" class="flex flex-col gap-2 border-t border-rule pt-3">
            <Label for="group-role">{{ t('groups.roleField') }}</Label>
            <NativeSelect id="group-role" v-model="roleId">
              <option value="">{{ t('groups.rolePlaceholder') }}</option>
              <option v-for="role in roleChoices" :key="role.id" :value="role.id">
                {{ role.name }} · {{ role.scopes.join(' ') }}
              </option>
            </NativeSelect>
            <p class="text-[11.5px] leading-snug text-ink-faint">{{ t('groups.roleHint') }}</p>
            <div class="flex flex-wrap gap-1.5">
              <Button variant="secondary" size="sm" type="button" :disabled="bindRole.isPending.value" @click="submitBind">
                {{ t('groups.bindRole') }}
              </Button>
              <Button variant="ghost" size="sm" type="button" :disabled="unbindRole.isPending.value" @click="submitUnbind">
                {{ t('groups.unbindRole') }}
              </Button>
            </div>
            <p v-if="roleError" class="text-[12.5px] text-deny">{{ roleError }}</p>
          </div>
        </div>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="membersOpen = false">{{ t('common.close') }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>

    <Dialog v-model:open="deleteOpen">
      <DialogContent class="max-w-[440px]">
        <DialogHeader>
          <DialogTitle>{{ t('groups.deleteTitle', { name: deleteTarget?.name ?? '' }) }}</DialogTitle>
          <DialogDescription>{{ t('groups.deleteDescription') }}</DialogDescription>
        </DialogHeader>

        <p v-if="deleteError" class="text-[12.5px] text-deny">{{ deleteError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="deleteOpen = false">{{ t('common.cancel') }}</Button>
          <Button variant="danger" type="button" :disabled="deleteGroup.isPending.value" @click="confirmDelete">
            {{ deleteGroup.isPending.value ? t('common.saving') : t('groups.delete') }}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>
</template>
