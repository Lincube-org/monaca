<script setup lang="ts">
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Label,
  NativeSelect,
  ScopeBadge,
  toast,
} from "@monaca/ui";
import { Plus, RefreshCw } from "lucide-vue-next";
import { computed, ref, watch } from "vue";

import { describeError } from "@/api/contract";
import type {
  Member,
  OrganizationEmailDomain,
  OrganizationInvitation,
  OrgRole,
  OrgRoleDetail,
} from "@/api/types";
import DataView from "@/components/DataView.vue";
import type { DataColumn } from "@/components/data-view";
import PageHeader from "@/components/PageHeader.vue";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import {
  useAddMember,
  useAddOrgEmailDomain,
  useAssignOrgRole,
  useCreateOrgInvitation,
  useMembers,
  useMemberRoles,
  useOrgEmailDomains,
  useOrgInvitations,
  useOrgRoles,
  useRemoveOrgEmailDomain,
  useRevokeOrgInvitation,
  useUnassignOrgRole,
} from "@/queries";
import { useUiStore } from "@/stores/ui";

/**
 * Members.
 *
 * A flat table, because that is what the data is: one row per account, three facts each. No
 * avatars (there are none in the contract), no expandable rows, no grouping — the moment a table
 * of five rows needs a disclosure triangle, it should have been a different page.
 */
const ui = useUiStore();
const canWrite = useCanWrite();
const org = computed(() => ui.org);

const members = useMembers(org);
const addMember = useAddMember(org);

const domainsQuery = useOrgEmailDomains(org);
const addEmailDomain = useAddOrgEmailDomain(org);
const removeEmailDomain = useRemoveOrgEmailDomain(org);

const domains = computed(() => domainsQuery.data.value?.items ?? []);

/**
 * Invitations.
 *
 * An invitation admits one address at its next sign-in, with the role it carries. It is not an
 * email — the server sends none — so the page says plainly that the address is what matters, and
 * the list is only the invitations that are still live.
 */
const invitationsQuery = useOrgInvitations(org);
const createInvitation = useCreateOrgInvitation(org);
const revokeInvitation = useRevokeOrgInvitation(org);

const invitations = computed(() => invitationsQuery.data.value?.items ?? []);
const invitationEmail = ref("");
const invitationRole = ref<OrgRole>("member");
const invitationDays = ref("7");
const invitationError = ref<string | null>(null);

const revokeInvitationOpen = ref(false);
const revokeInvitationTarget = ref<OrganizationInvitation | null>(null);
const revokeInvitationError = ref<string | null>(null);

const open = ref(false);
const accountId = ref("");
const role = ref<OrgRole>("member");
const formError = ref<string | null>(null);

const roleLabel: Record<OrgRole, string> = {
  owner: t("members.roleOwner"),
  admin: t("members.roleAdmin"),
  member: t("members.roleMember"),
};

const stats = computed(() => {
  const items: string[] = [];
  if (members.data.value) items.push(t("members.count", { count: members.data.value.items.length }));
  if (domainsQuery.data.value) {
    const count = domains.value.length;
    items.push(count === 1 ? t("members.domainsCountOne") : t("members.domainsCount", { count }));
  }
  if (invitationsQuery.data.value) {
    const count = invitations.value.length;
    items.push(
      count === 1 ? t("members.invitationsCountOne") : t("members.invitationsCount", { count }),
    );
  }
  return items;
});

/** The account id must look like a typed id before we spend a round trip on it (§5.2). */
const accountIdLooksValid = computed(() => /^acc_[0-9abcdefghjkmnpqrstvwxyz]{26}$/.test(accountId.value.trim()));

function openDialog(): void {
  accountId.value = "";
  role.value = "member";
  formError.value = null;
  open.value = true;
}

watch(accountId, () => (formError.value = null));

async function submit(): Promise<void> {
  if (!accountIdLooksValid.value) {
    formError.value = t("members.accountIdHint");
    return;
  }
  formError.value = null;
  try {
    const member = await addMember.mutateAsync({ account_id: accountId.value.trim(), role: role.value });
    toast({
      title: t("members.added"),
      description: t("members.addedDescription", { email: member.email, role: roleLabel[member.role] }),
      variant: "success",
    });
    open.value = false;
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

/**
 * Org role assignments.
 *
 * The API lists assignments per member, not per role, so the dialog is opened from the member side
 * and fetches only that member's roles. The available select is the org's role list minus what is
 * already held, which makes a repeated assignment impossible to initiate from the UI.
 */
const rolesQuery = useOrgRoles(org);
const assignAccount = ref<Member | null>(null);
const rolesDialogOpen = ref(false);
const selectedRoleId = ref("");
const assignmentError = ref<string | null>(null);

const memberRoles = useMemberRoles(org, computed(() => assignAccount.value?.account_id ?? null));
const assignRole = useAssignOrgRole(org);
const unassignRole = useUnassignOrgRole(org);

const assignedRoles = computed(() => memberRoles.data.value?.items ?? []);
const availableRoles = computed(() =>
  (rolesQuery.data.value?.items ?? []).filter(
    (role) => !assignedRoles.value.some((assigned) => assigned.id === role.id),
  ),
);

watch(
  availableRoles,
  (roles) => {
    if (!roles.some((role) => role.id === selectedRoleId.value)) {
      selectedRoleId.value = roles[0]?.id ?? "";
    }
  },
  { immediate: true },
);

function openRoles(member: Member): void {
  assignAccount.value = member;
  selectedRoleId.value = "";
  assignmentError.value = null;
  rolesDialogOpen.value = true;
}

async function assignSelected(): Promise<void> {
  const account = assignAccount.value;
  if (!account || selectedRoleId.value.length === 0) return;
  assignmentError.value = null;
  try {
    await assignRole.mutateAsync({ accountId: account.account_id, role_id: selectedRoleId.value });
    const role = rolesQuery.data.value?.items.find((candidate) => candidate.id === selectedRoleId.value);
    toast({
      title: t("members.assigned"),
      description: t("members.assignedDescription", {
        role: role?.name ?? selectedRoleId.value,
        email: account.email,
      }),
      variant: "success",
    });
  } catch (error) {
    assignmentError.value = describeError(error).title;
  }
}

async function removeRole(role: OrgRoleDetail): Promise<void> {
  const account = assignAccount.value;
  if (!account) return;
  assignmentError.value = null;
  try {
    await unassignRole.mutateAsync({ accountId: account.account_id, roleId: role.id });
    toast({
      title: t("members.unassigned"),
      description: t("members.unassignedDescription", { role: role.name, email: account.email }),
      variant: "success",
    });
  } catch (error) {
    assignmentError.value = describeError(error).title;
  }
}

/**
 * Email domains.
 *
 * A domain is the one membership rule an admin can set without knowing an account id: anyone whose
 * primary email is at it joins at sign-in. The form mirrors the server's DNS rule locally so the
 * common mistake is caught before a round trip, and the duplicate case still surfaces the 409 the
 * server would give, because two orgs may not claim the same domain.
 */
const domainInput = ref("");
const domainError = ref<string | null>(null);

const removeDomainOpen = ref(false);
const removeTarget = ref<OrganizationEmailDomain | null>(null);
const removeDomainError = ref<string | null>(null);

watch(domainInput, () => (domainError.value = null));

function normaliseDomain(raw: string): string {
  return raw.trim().toLowerCase();
}

/** The same rule the `organization_email_domains` CHECK constraint fixes (§5.6). */
function domainLooksValid(raw: string): boolean {
  const domain = normaliseDomain(raw);
  if (domain.length < 2 || domain.length > 100) return false;
  return domain
    .split(".")
    .every(
      (label) =>
        label.length >= 1 &&
        label.length <= 63 &&
        !label.startsWith("-") &&
        !label.endsWith("-") &&
        /^[a-z0-9-]+$/.test(label),
    );
}

async function addDomain(): Promise<void> {
  const domain = normaliseDomain(domainInput.value);
  if (!domainLooksValid(domain)) {
    domainError.value = t("members.invalidDomain");
    return;
  }
  domainError.value = null;
  try {
    const created = await addEmailDomain.mutateAsync({ domain });
    domainInput.value = "";
    toast({
      title: t("members.domainAdded"),
      description: t("members.domainAddedDescription", { domain: created.domain, org: org.value }),
      variant: "success",
    });
  } catch (error) {
    domainError.value = describeError(error).title;
  }
}

function openRemoveDomain(entry: OrganizationEmailDomain): void {
  removeTarget.value = entry;
  removeDomainError.value = null;
  removeDomainOpen.value = true;
}

async function confirmRemoveDomain(): Promise<void> {
  const target = removeTarget.value;
  if (!target) return;
  removeDomainError.value = null;
  try {
    await removeEmailDomain.mutateAsync(target.domain);
    removeDomainOpen.value = false;
    toast({
      title: t("members.domainRemoved"),
      description: t("members.domainRemovedDescription", { domain: target.domain, org: org.value }),
      variant: "success",
    });
  } catch (error) {
    removeDomainError.value = describeError(error).title;
  }
}

function formatDate(at: string): string {
  const parsed = new Date(at);
  return Number.isNaN(parsed.getTime()) ? at : parsed.toISOString().slice(0, 10);
}

/** The same address rule the server applies before an invitation is written (§6.2). */
function invitationEmailLooksValid(raw: string): boolean {
  const email = raw.trim().toLowerCase();
  return /^[^@\s]+@[^@\s]+$/.test(email);
}

watch(invitationEmail, () => (invitationError.value = null));

async function inviteByEmail(): Promise<void> {
  const email = invitationEmail.value.trim().toLowerCase();
  if (!invitationEmailLooksValid(email)) {
    invitationError.value = t("members.invalidEmail");
    return;
  }
  invitationError.value = null;
  try {
    const created = await createInvitation.mutateAsync({
      email,
      role: invitationRole.value,
      expires_in_days: Number(invitationDays.value),
    });
    invitationEmail.value = "";
    toast({
      title: t("members.invitationCreated"),
      description: t("members.invitationCreatedDescription", {
        email: created.email,
        role: roleLabel[created.role],
        org: org.value,
      }),
      variant: "success",
    });
  } catch (error) {
    invitationError.value = describeError(error).title;
  }
}

function openRevokeInvitation(entry: OrganizationInvitation): void {
  revokeInvitationTarget.value = entry;
  revokeInvitationError.value = null;
  revokeInvitationOpen.value = true;
}

async function confirmRevokeInvitation(): Promise<void> {
  const target = revokeInvitationTarget.value;
  if (!target) return;
  revokeInvitationError.value = null;
  try {
    await revokeInvitation.mutateAsync(target.id);
    revokeInvitationOpen.value = false;
    toast({
      title: t("members.invitationRevoked"),
      description: t("members.invitationRevokedDescription", { email: target.email, org: org.value }),
      variant: "success",
    });
  } catch (error) {
    revokeInvitationError.value = describeError(error).title;
  }
}
const columns: DataColumn[] = [
  { key: "name", label: t("members.account"), primary: true },
  { key: "email", label: t("members.email") },
  { key: "role", label: t("members.role") },
  { key: "accountId", label: t("members.accountId") },
  { key: "actions", label: "", cards: false },
];
</script>

<template>
  <div class="flex flex-col gap-5">
    <PageHeader
      :title="t('members.title')"
      :subtitle="t('members.subtitle', { org })"
      :stats="stats"
    >
      <template #actions>
        <Button variant="ghost" size="sm" @click="members.refetch()">
          <RefreshCw :class="members.isFetching.value ? 'animate-spin' : ''" />
          {{ t('common.refresh') }}
        </Button>
        <Button :disabled="!canWrite" variant="primary" size="sm" @click="openDialog">
          <Plus />
          {{ t('members.invite') }}
        </Button>
      </template>
    </PageHeader>

    <QueryBoundary
      :loading="members.isPending.value"
      :error="members.error.value"
      :empty="(members.data.value?.items.length ?? 0) === 0"
      :empty-title="t('members.empty')"
      :empty-hint="t('members.emptyHint')"
      :on-retry="() => members.refetch()"
    >
      <template #empty-action>
        <Button variant="primary" size="sm" class="mt-2" @click="openDialog">
          <Plus />
          {{ t('members.invite') }}
        </Button>
      </template>

      <DataView
        :columns="columns"
        :rows="members.data.value?.items ?? []"
        row-key="account_id"
        storage-key="members"
      >
        <template #cell-name="{ row: member }">
          <span class="font-medium text-ink">{{ member.email.split('@')[0] }}</span>
        </template>
        <template #cell-email="{ row: member }">
          <span class="text-ink-muted">{{ member.email }}</span>
        </template>
        <template #cell-role="{ row: member }">
          <Badge :variant="member.role === 'owner' ? 'brand' : member.role === 'admin' ? 'info' : 'muted'">
            {{ roleLabel[member.role] }}
          </Badge>
        </template>
        <template #cell-accountId="{ row: member }">
          <span class="mono-data text-[11.5px] text-ink-faint">{{ member.account_id }}</span>
        </template>
        <template #cell-actions="{ row: member }">
          <div class="flex flex-wrap justify-end gap-1.5">
            <Button variant="secondary" size="xs" @click="openRoles(member)">{{ t('members.orgRoles') }}</Button>
          </div>
        </template>
        <template #card-actions="{ row: member }">
          <Button variant="secondary" size="xs" @click="openRoles(member)">{{ t('members.orgRoles') }}</Button>
        </template>
      </DataView>
    </QueryBoundary>

    <Card>
      <CardHeader>
        <CardTitle>{{ t('members.invitations') }}</CardTitle>
        <CardDescription>{{ t('members.invitationsHint', { org }) }}</CardDescription>
      </CardHeader>
      <CardContent class="flex flex-col gap-2.5">
        <p v-if="invitationsQuery.isPending.value" class="text-[12px] text-ink-faint">
          {{ t('common.loading') }}
        </p>

        <p v-else-if="invitationsQuery.error.value" class="flex items-center gap-2 text-[12.5px] text-deny">
          {{ describeError(invitationsQuery.error.value).title }}
          <Button variant="link" size="xs" @click="invitationsQuery.refetch()">
            {{ t('common.retry') }}
          </Button>
        </p>

        <div v-else-if="invitations.length > 0" class="divide-y divide-rule rounded-md border border-rule">
          <div
            v-for="entry in invitations"
            :key="entry.id"
            class="flex items-center gap-3 px-3 py-2"
          >
            <span class="min-w-0 flex-1 truncate text-[12.5px] text-ink">{{ entry.email }}</span>
            <Badge :variant="entry.role === 'owner' ? 'brand' : entry.role === 'admin' ? 'info' : 'muted'">
              {{ roleLabel[entry.role] }}
            </Badge>
            <span
              class="mono-data shrink-0 text-[11px] text-ink-faint"
              :title="t('members.invitationExpires', { date: formatDate(entry.expires_at) })"
            >
              {{ formatDate(entry.expires_at) }}
            </span>
            <Button
              variant="secondary"
              size="xs"
              :disabled="revokeInvitation.isPending.value"
              @click="openRevokeInvitation(entry)"
            >
              {{ t('members.invitationRevoke') }}
            </Button>
          </div>
        </div>

        <div v-else class="rounded-md border border-dashed border-rule px-3 py-3">
          <p class="text-[12.5px] font-medium text-ink">{{ t('members.invitationsEmpty') }}</p>
          <p class="mt-0.5 text-[11.5px] leading-snug text-ink-faint">
            {{ t('members.invitationsEmptyHint') }}
          </p>
        </div>

        <form class="flex flex-wrap items-end gap-2 pt-1" @submit.prevent="inviteByEmail">
          <div class="flex min-w-[220px] flex-1 flex-col gap-1.5">
            <Label for="org-invitation-email">{{ t('members.invitationEmail') }}</Label>
            <Input
              id="org-invitation-email"
              v-model="invitationEmail"
              :invalid="invitationEmail.length > 0 && !invitationEmailLooksValid(invitationEmail)"
              :placeholder="t('members.invitationPlaceholder')"
              autocomplete="off"
              spellcheck="false"
            />
          </div>
          <div class="flex w-[120px] flex-col gap-1.5">
            <Label for="org-invitation-role">{{ t('members.role') }}</Label>
            <NativeSelect id="org-invitation-role" v-model="invitationRole">
              <option value="member">{{ roleLabel.member }}</option>
              <option value="admin">{{ roleLabel.admin }}</option>
              <option value="owner">{{ roleLabel.owner }}</option>
            </NativeSelect>
          </div>
          <div class="flex w-[120px] flex-col gap-1.5">
            <Label for="org-invitation-days">{{ t('members.invitationDays') }}</Label>
            <NativeSelect id="org-invitation-days" v-model="invitationDays">
              <option value="1">{{ t('members.invitationDaysOne') }}</option>
              <option value="7">{{ t('members.invitationDaysSeven') }}</option>
              <option value="30">{{ t('members.invitationDaysThirty') }}</option>
            </NativeSelect>
          </div>
          <Button
            variant="primary"
            size="sm"
            type="submit"
            :disabled="createInvitation.isPending.value || !invitationEmailLooksValid(invitationEmail)"
          >
            {{ createInvitation.isPending.value ? t('common.saving') : t('members.invitationInvite') }}
          </Button>
        </form>
        <p class="text-[11.5px] leading-snug text-ink-faint">{{ t('members.invitationHint') }}</p>
        <p v-if="invitationError" class="text-[12.5px] text-deny">{{ invitationError }}</p>
      </CardContent>
    </Card>

    <Card>
      <CardHeader>
        <CardTitle>{{ t('members.emailDomains') }}</CardTitle>
        <CardDescription>{{ t('members.emailDomainsHint', { org }) }}</CardDescription>
      </CardHeader>
      <CardContent class="flex flex-col gap-2.5">
        <p v-if="domainsQuery.isPending.value" class="text-[12px] text-ink-faint">
          {{ t('common.loading') }}
        </p>

        <p v-else-if="domainsQuery.error.value" class="flex items-center gap-2 text-[12.5px] text-deny">
          {{ describeError(domainsQuery.error.value).title }}
          <Button variant="link" size="xs" @click="domainsQuery.refetch()">
            {{ t('common.retry') }}
          </Button>
        </p>

        <div v-else-if="domains.length > 0" class="divide-y divide-rule rounded-md border border-rule">
          <div
            v-for="entry in domains"
            :key="entry.domain"
            class="flex items-center gap-3 px-3 py-2"
          >
            <span class="mono-data min-w-0 flex-1 truncate text-[12.5px] text-ink">{{ entry.domain }}</span>
            <span class="mono-data shrink-0 text-[11px] text-ink-faint">{{ formatDate(entry.created_at) }}</span>
            <Button
              variant="secondary"
              size="xs"
              :disabled="removeEmailDomain.isPending.value"
              @click="openRemoveDomain(entry)"
            >
              {{ t('members.domainRemove') }}
            </Button>
          </div>
        </div>

        <div v-else class="rounded-md border border-dashed border-rule px-3 py-3">
          <p class="text-[12.5px] font-medium text-ink">{{ t('members.emailDomainsEmpty') }}</p>
          <p class="mt-0.5 text-[11.5px] leading-snug text-ink-faint">
            {{ t('members.emailDomainsEmptyHint') }}
          </p>
        </div>

        <form class="flex items-end gap-2 pt-1" @submit.prevent="addDomain">
          <div class="flex min-w-0 flex-1 flex-col gap-1.5">
            <Label for="org-email-domain">{{ t('members.domainField') }}</Label>
            <Input
              id="org-email-domain"
              v-model="domainInput"
              :invalid="domainInput.length > 0 && !domainLooksValid(domainInput)"
              :placeholder="t('members.domainPlaceholder')"
              autocomplete="off"
              spellcheck="false"
              class="mono-data text-[12.5px]"
            />
          </div>
          <Button
            variant="primary"
            size="sm"
            type="submit"
            :disabled="addEmailDomain.isPending.value || !domainLooksValid(domainInput)"
          >
            {{ addEmailDomain.isPending.value ? t('common.saving') : t('members.addDomain') }}
          </Button>
        </form>
        <p class="text-[11.5px] leading-snug text-ink-faint">{{ t('members.domainHint') }}</p>
        <p v-if="domainError" class="text-[12.5px] text-deny">{{ domainError }}</p>
      </CardContent>
    </Card>

    <Dialog v-model:open="open">
      <DialogContent class="max-w-[440px]">
        <DialogHeader>
          <DialogTitle>{{ t('members.inviteTitle', { org }) }}</DialogTitle>
          <DialogDescription>{{ t('members.inviteDescription') }}</DialogDescription>
        </DialogHeader>

        <form class="flex flex-col gap-3.5" @submit.prevent="submit">
          <div class="flex flex-col gap-1.5">
            <Label for="member-account">{{ t('members.accountId') }}</Label>
            <Input
              id="member-account"
              v-model="accountId"
              :invalid="accountId.length > 0 && !accountIdLooksValid"
              placeholder="acc_01h455vb4pex5vsknk084sn02q"
              autocomplete="off"
              spellcheck="false"
            />
            <p class="text-[11.5px] leading-snug text-ink-faint">{{ t('members.accountIdHint') }}</p>
          </div>

          <div class="flex flex-col gap-1.5">
            <Label for="member-role">{{ t('members.role') }}</Label>
            <NativeSelect id="member-role" v-model="role">
              <option value="member">{{ roleLabel.member }}</option>
              <option value="admin">{{ roleLabel.admin }}</option>
              <option value="owner">{{ roleLabel.owner }}</option>
            </NativeSelect>
          </div>

          <p v-if="formError" class="text-[12.5px] text-deny">{{ formError }}</p>

          <DialogFooter>
            <Button variant="ghost" type="button" @click="open = false">{{ t('common.cancel') }}</Button>
            <Button variant="primary" type="submit" :disabled="addMember.isPending.value">
              {{ addMember.isPending.value ? t('common.saving') : t('members.invite') }}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>

    <Dialog v-model:open="rolesDialogOpen">
      <DialogContent class="max-w-[520px]">
        <DialogHeader>
          <DialogTitle>{{ t('members.orgRolesTitle', { email: assignAccount?.email ?? '' }) }}</DialogTitle>
          <DialogDescription>{{ t('members.orgRolesDescription', { org }) }}</DialogDescription>
        </DialogHeader>

        <div class="flex flex-col gap-2">
          <p v-if="memberRoles.isPending.value" class="text-[12.5px] text-ink-faint">
            {{ t('members.orgRolesLoading') }}
          </p>
          <p v-else-if="memberRoles.error.value" class="text-[12.5px] text-deny">
            {{ describeError(memberRoles.error.value).title }}
          </p>
          <p v-else-if="assignedRoles.length === 0" class="text-[12.5px] text-ink-faint">
            {{ t('members.orgRolesEmpty') }}
          </p>
          <div v-else class="divide-y divide-rule rounded-md border border-rule">
            <div v-for="role in assignedRoles" :key="role.id" class="flex items-center gap-2 px-2.5 py-2">
              <div class="min-w-0 flex-1">
                <span class="block text-[12.5px] font-medium text-ink">{{ role.name }}</span>
                <span class="mt-0.5 flex flex-wrap gap-1">
                  <ScopeBadge v-for="scope in role.scopes" :key="scope" :scope="scope" />
                </span>
              </div>
              <Button
                variant="secondary"
                size="xs"
                :disabled="unassignRole.isPending.value"
                @click="removeRole(role)"
              >
                {{ t('members.unassign') }}
              </Button>
            </div>
          </div>
        </div>

        <div class="flex flex-col gap-1.5 border-t border-rule pt-3">
          <div v-if="availableRoles.length > 0" class="flex items-end gap-2">
            <div class="flex min-w-0 flex-1 flex-col gap-1.5">
              <Label for="member-role-assign">{{ t('members.assignRole') }}</Label>
              <NativeSelect id="member-role-assign" v-model="selectedRoleId">
                <option v-for="role in availableRoles" :key="role.id" :value="role.id">{{ role.name }}</option>
              </NativeSelect>
            </div>
            <Button
              variant="primary"
              size="sm"
              :disabled="assignRole.isPending.value"
              @click="assignSelected"
            >
              {{ assignRole.isPending.value ? t('common.saving') : t('members.assign') }}
            </Button>
          </div>
          <p v-else class="text-[11.5px] text-ink-faint">{{ t('members.allRolesAssigned') }}</p>
          <p v-if="assignmentError" class="text-[12.5px] text-deny">{{ assignmentError }}</p>
        </div>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="rolesDialogOpen = false">{{ t('common.close') }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>

    <Dialog v-model:open="revokeInvitationOpen">
      <DialogContent class="max-w-[440px]">
        <DialogHeader>
          <DialogTitle>
            {{ t('members.invitationRevokeTitle', { email: revokeInvitationTarget?.email ?? '' }) }}
          </DialogTitle>
          <DialogDescription>
            {{ t('members.invitationRevokeDescription', { email: revokeInvitationTarget?.email ?? '', org }) }}
          </DialogDescription>
        </DialogHeader>

        <p v-if="revokeInvitationError" class="text-[12.5px] text-deny">{{ revokeInvitationError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="revokeInvitationOpen = false">
            {{ t('common.cancel') }}
          </Button>
          <Button
            variant="danger"
            type="button"
            :disabled="revokeInvitation.isPending.value"
            @click="confirmRevokeInvitation"
          >
            {{ revokeInvitation.isPending.value ? t('common.saving') : t('members.invitationRevoke') }}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>

    <Dialog v-model:open="removeDomainOpen">
      <DialogContent class="max-w-[440px]">
        <DialogHeader>
          <DialogTitle>
            {{ t('members.domainRemoveTitle', { domain: removeTarget?.domain ?? '' }) }}
          </DialogTitle>
          <DialogDescription>
            {{ t('members.domainRemoveDescription', { domain: removeTarget?.domain ?? '', org }) }}
          </DialogDescription>
        </DialogHeader>

        <p v-if="removeDomainError" class="text-[12.5px] text-deny">{{ removeDomainError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="removeDomainOpen = false">
            {{ t('common.cancel') }}
          </Button>
          <Button
            variant="danger"
            type="button"
            :disabled="removeEmailDomain.isPending.value"
            @click="confirmRemoveDomain"
          >
            {{ removeEmailDomain.isPending.value ? t('common.saving') : t('members.domainRemove') }}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>
</template>
