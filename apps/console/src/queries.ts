import { useMutation, useQuery, useQueryClient, type UseQueryReturnType } from "@tanstack/vue-query";
import { computed, toValue, type MaybeRefOrGetter } from "vue";

import { api } from "@/api";
import { queryKeys } from "@/api/keys";
import type {
  AccountSession,
  AccountSecurity,
  AccountWithRoles,
  AccountDetail,
  AddMemberRequest,
  AddOrgEmailDomainRequest,
  Agent,
  ApiResource,
  AssignOrgRoleRequest,
  AuditIntegrity,
  AuditPage,
  Client,
  ClientAccessRuleInput,
  CreateMcpServerRequest,
  McpServer,
  McpServerRequest,
  Group,
  CreateGroupRequest,
  ClientAccessRuleList,
  ClientSecret,
  Connector,
  CreateAccountRequest,
  CreateAgentRequest,
  CreateApiResourceRequest,
  CreateClientRequest,
  CreateConnectorRequest,
  CreateTenantDomainRequest,
  CreateGrantRequest,
  CreateOrganizationRequest,
  CreateOrgInvitationRequest,
  ApiKey,
  CustomFieldDefinition,
  CreateCustomFieldRequest,
  WorkloadTrust,
  CreateWorkloadTrustRequest,
  CreatedApiKey,
  Hook,
  CreatedHook,
  CreateHookRequest,
  SamlConnector,
  SamlSpKey,
  PutSamlSpKeyRequest,
  CreateSamlConnectorRequest,
  SigningKey,
  CreateApiKeyRequest,
  CreateLdapConnectorRequest,
  CreateOrgRoleRequest,
  CreateSsoConnectorRequest,
  UpdateConnectorRequest,
  CreateTenantRoleRequest,
  CreateWebhookRequest,
  CreatedClient,
  CreatedWebhook,
  DeliveryConnector,
  EmailTemplate,
  Grant,
  MessageTemplate,
  ListAuditQuery,
  ListTenantAuditQuery,
  LdapConnector,
  Member,
  Organization,
  OrganizationEmailDomain,
  OrganizationInvitation,
  OrgRoleDetail,
  Page,
  RateLimits,
  RegisterAgentKeyRequest,
  RevokedSessions,
  SessionInfo,
  SignInCopy,
  SignInExperience,
  SsoConnector,
  TenantDomain,
  TenantDomainAction,
  Tenant,
  TenantRole,
  UpdateSignInCopyRequest,
  UpdateAccountRequest,
  UpdateApiResourceRequest,
  UpdateClientRequest,
  UpdateDeliveryConnectorRequest,
  UpdateEmailTemplateRequest,
  UpdateMessageTemplateRequest,
  UpdateOrganizationRequest,
  UpdateOrgRoleRequest,
  UpdateRateLimitsRequest,
  UpdateSignInExperienceRequest,
  UpdateTenantRequest,
  UpdateTenantRoleRequest,
  UpdateUsageRequest,
  UpdateWebhookRequest,
  Usage,
  Webhook,
  WebhookDelivery,
  WebhookSecret,
} from "@/api/types";

/**
 * The one place the console talks to the API.
 *
 * Pages import these hooks and never `api` directly, so every fetch has a cache key, a retry policy
 * and an invalidation rule in one file. `org` is passed as a getter rather than a string because the
 * header's org switcher can change it at any time — a captured string would keep a stale page
 * mounted against the wrong organization.
 */

const STALE = {
  /** Membership and grants change rarely; a minute of staleness is invisible and saves round trips. */
  slow: 60_000,
  /** Audit grows constantly, so it is refetched by focus rather than trusted for long. */
  fast: 10_000,
} as const;

type OrgRef = MaybeRefOrGetter<string>;

function orgValue(org: OrgRef): string {
  return toValue(org);
}

export function useSession(): UseQueryReturnType<SessionInfo, Error> {
  return useQuery({
    queryKey: queryKeys.session(),
    queryFn: () => api.getSession(),
    staleTime: STALE.slow,
    retry: false,
  });
}

export function useTenant(): UseQueryReturnType<Tenant, Error> {
  return useQuery({
    queryKey: queryKeys.tenant(),
    queryFn: () => api.getTenant(),
    staleTime: STALE.slow,
  });
}

export function useUpdateTenant() {
  const client = useQueryClient();
  return useMutation<Tenant, Error, UpdateTenantRequest>({
    mutationFn: (body) => api.updateTenant(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.tenant() });
      void client.invalidateQueries({ queryKey: queryKeys.session() });
      invalidateTenantAudit(client);
    },
  });
}

export function useTenantDomains(): UseQueryReturnType<Page<TenantDomain>, Error> {
  return useQuery({
    queryKey: ["tenant-domains"],
    queryFn: () => api.listTenantDomains(),
    staleTime: STALE.slow,
  });
}

export function useCreateTenantDomain() {
  const client = useQueryClient();
  return useMutation<TenantDomain, Error, CreateTenantDomainRequest>({
    mutationFn: (body) => api.createTenantDomain(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["tenant-domains"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useTenantDomainAction() {
  const client = useQueryClient();
  return useMutation<TenantDomain, Error, { host: string; action: TenantDomainAction }>({
    mutationFn: ({ host, action }) => api.tenantDomainAction(host, action),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["tenant-domains"] });
      invalidateTenantAudit(client);
    },
  });
}
/**
 * Synchronous hooks.
 *
 * A hook is a decision point inside a sign-in flow, so every mutation here invalidates the tenant
 * audit trail: a hook that starts refusing is visible there and nowhere else.
 */
export function useHooks(): UseQueryReturnType<Page<Hook>, Error> {
  return useQuery({
    queryKey: ["hooks"],
    queryFn: () => api.listHooks(),
    staleTime: STALE.slow,
  });
}

export function useCreateHook() {
  const client = useQueryClient();
  return useMutation<CreatedHook, Error, CreateHookRequest>({
    mutationFn: (body) => api.createHook(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["hooks"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useUpdateHook() {
  const client = useQueryClient();
  return useMutation<Hook, Error, { hook: string; body: Partial<CreateHookRequest> }>({
    mutationFn: ({ hook, body }) => api.updateHook(hook, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["hooks"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteHook() {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (hook) => api.deleteHook(hook),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["hooks"] });
      invalidateTenantAudit(client);
    },
  });
}

/**
 * Workload identity trust relationships.
 *
 * Registering one widens who may become an agent, and revoking one closes it, so both invalidate the
 * audit trail: the pair of events is the record of that widening.
 */
export function useWorkloadTrust(): UseQueryReturnType<Page<WorkloadTrust>, Error> {
  return useQuery({
    queryKey: ["workload-trust"],
    queryFn: () => api.listWorkloadTrust(),
    staleTime: STALE.slow,
  });
}

export function useCreateWorkloadTrust() {
  const client = useQueryClient();
  return useMutation<WorkloadTrust, Error, CreateWorkloadTrustRequest>({
    mutationFn: (body) => api.createWorkloadTrust(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["workload-trust"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteWorkloadTrust() {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (id) => api.deleteWorkloadTrust(id),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["workload-trust"] });
      invalidateTenantAudit(client);
    },
  });
}

/**
 * Custom field definitions.
 *
 * A definition is schema for every account in the tenant, so the list is cached and every mutation
 * invalidates the audit trail: adding a required field immediately affects what an account write may
 * omit.
 */
export function useCustomFields(): UseQueryReturnType<Page<CustomFieldDefinition>, Error> {
  return useQuery({
    queryKey: ["custom-fields"],
    queryFn: () => api.listCustomFields(),
    staleTime: STALE.slow,
  });
}

export function useCreateCustomField() {
  const client = useQueryClient();
  return useMutation<CustomFieldDefinition, Error, CreateCustomFieldRequest>({
    mutationFn: (body) => api.createCustomField(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["custom-fields"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteCustomField() {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (key) => api.deleteCustomField(key),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["custom-fields"] });
      invalidateTenantAudit(client);
    },
  });
}

/**
 * The SP key pair.
 *
 * Absence is a state, not an error: a tenant that has never uploaded one answers `null` and the card
 * offers the upload instead of an error branch.
 */
export function useSamlSpKey(): UseQueryReturnType<SamlSpKey | null, Error> {
  return useQuery({
    queryKey: ["saml-sp-key"],
    queryFn: () => api.getSamlSpKey(),
    staleTime: STALE.slow,
  });
}

export function usePutSamlSpKey() {
  const client = useQueryClient();
  return useMutation<void, Error, PutSamlSpKeyRequest>({
    mutationFn: (body) => api.putSamlSpKey(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["saml-sp-key"] });
      invalidateTenantAudit(client);
    },
  });
}

/**
 * SAML identity providers.
 *
 * Creating one is a paste: the trust anchor is the IdP's metadata document, and everything else
 * (entity id, ACS, SP metadata URL) is derived from it or from this deployment's host.
 */
export function useSamlConnectors(): UseQueryReturnType<Page<SamlConnector>, Error> {
  return useQuery({
    queryKey: ["saml-connectors"],
    queryFn: () => api.listSamlConnectors(),
    staleTime: STALE.slow,
  });
}

export function useCreateSamlConnector() {
  const client = useQueryClient();
  return useMutation<SamlConnector, Error, CreateSamlConnectorRequest>({
    mutationFn: (body) => api.createSamlConnector(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["saml-connectors"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteSamlConnector() {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (connector) => api.deleteSamlConnector(connector),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["saml-connectors"] });
      invalidateTenantAudit(client);
    },
  });
}

/**
 * Signing keys.
 *
 * Rotation is the one operation here, and it is not reversible: the previous key moves into its
 * overlap window and stops signing. The card confirms before calling it.
 */
export function useSigningKeys(): UseQueryReturnType<Page<SigningKey>, Error> {
  return useQuery({
    queryKey: ["signing-keys"],
    queryFn: () => api.listSigningKeys(),
    staleTime: STALE.slow,
  });
}

export function useRotateSigningKey() {
  const client = useQueryClient();
  return useMutation<SigningKey, Error, number | undefined>({
    mutationFn: (overlapSecs) => api.rotateSigningKey(overlapSecs),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["signing-keys"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useRetireSigningKey() {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (kid) => api.retireSigningKey(kid),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["signing-keys"] });
      invalidateTenantAudit(client);
    },
  });
}

/**
 * Machine credentials.
 *
 * Creating one returns the secret exactly once, so the mutation's result is what the page reveals;
 * it is never refetched, because a refetch would carry an empty one and look like a bug.
 */
export function useApiKeys(): UseQueryReturnType<Page<ApiKey>, Error> {
  return useQuery({
    queryKey: ["api-keys"],
    queryFn: () => api.listApiKeys(),
    staleTime: STALE.slow,
  });
}

export function useCreateApiKey() {
  const client = useQueryClient();
  return useMutation<CreatedApiKey, Error, CreateApiKeyRequest>({
    mutationFn: (body) => api.createApiKey(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["api-keys"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useRevokeApiKey() {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (key) => api.revokeApiKey(key),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["api-keys"] });
      invalidateTenantAudit(client);
    },
  });
}

/**
 * LDAP / AD connectors.
 *
 * The list is small and changes rarely, so it is cached like the domain list; every mutation
 * invalidates the tenant audit trail as well, because a directory connector is a sign-in path.
 */
export function useLdapConnectors(): UseQueryReturnType<Page<LdapConnector>, Error> {
  return useQuery({
    queryKey: ["ldap-connectors"],
    queryFn: () => api.listLdapConnectors(),
    staleTime: STALE.slow,
  });
}

export function useCreateLdapConnector() {
  const client = useQueryClient();
  return useMutation<LdapConnector, Error, CreateLdapConnectorRequest>({
    mutationFn: (body) => api.createLdapConnector(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["ldap-connectors"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useUpdateLdapConnector() {
  const client = useQueryClient();
  return useMutation<
    LdapConnector,
    Error,
    { connector: string; body: Partial<CreateLdapConnectorRequest> }
  >({
    mutationFn: ({ connector, body }) => api.updateLdapConnector(connector, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["ldap-connectors"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteLdapConnector() {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (connector) => api.deleteLdapConnector(connector),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["ldap-connectors"] });
      invalidateTenantAudit(client);
    },
  });
}

export function useUsage(): UseQueryReturnType<Usage, Error> {
  return useQuery({
    queryKey: queryKeys.usage(),
    queryFn: () => api.getUsage(),
    staleTime: STALE.fast,
  });
}

export function useUpdateUsage() {
  const client = useQueryClient();
  return useMutation<Usage, Error, UpdateUsageRequest>({
    mutationFn: (body) => api.updateUsage(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.usage() });
      invalidateTenantAudit(client);
    },
  });
}

export function useOrganizations(): UseQueryReturnType<Page<Organization>, Error> {
  return useQuery({
    queryKey: queryKeys.organizations(),
    queryFn: () => api.listOrganizations(),
    staleTime: STALE.slow,
  });
}

export function useCreateOrganization() {
  const client = useQueryClient();
  return useMutation<Organization, Error, CreateOrganizationRequest>({
    mutationFn: (body) => api.createOrganization(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.organizations() });
      // A new org is not a membership yet, but the session's org list is what the header offers.
      void client.invalidateQueries({ queryKey: queryKeys.session() });
    },
  });
}

export function useUpdateOrganization() {
  const client = useQueryClient();
  return useMutation<Organization, Error, { organizationId: string; body: UpdateOrganizationRequest }>({
    mutationFn: ({ organizationId, body }) => api.updateOrganization(organizationId, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.organizations() });
    },
  });
}

export function useClients(): UseQueryReturnType<Page<Client>, Error> {
  return useQuery({
    queryKey: queryKeys.clients(),
    queryFn: () => api.listClients(),
    staleTime: STALE.slow,
  });
}

export function useCreateClient() {
  const client = useQueryClient();
  return useMutation<CreatedClient, Error, CreateClientRequest>({
    mutationFn: (body) => api.createClient(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.clients() });
      invalidateTenantAudit(client);
    },
  });
}

export function useUpdateClient() {
  const client = useQueryClient();
  return useMutation<Client, Error, { clientId: string; body: UpdateClientRequest }>({
    mutationFn: ({ clientId, body }) => api.updateClient(clientId, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.clients() });
      invalidateTenantAudit(client);
    },
  });
}

export function useRotateClientSecret() {
  const client = useQueryClient();
  return useMutation<ClientSecret, Error, { clientId: string }>({
    mutationFn: ({ clientId }) => api.rotateClientSecret(clientId),
    onSuccess: () => invalidateTenantAudit(client),
  });
}

export function useClientAccessRules(
  clientId: MaybeRefOrGetter<string | null>,
): UseQueryReturnType<ClientAccessRuleList, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.clientAccessRules(toValue(clientId) ?? "none")),
    queryFn: () => api.listClientAccessRules(toValue(clientId) ?? ""),
    enabled: computed(() => toValue(clientId) !== null),
    staleTime: STALE.fast,
  });
}

export function useReplaceClientAccessRules() {
  const client = useQueryClient();
  return useMutation<
    ClientAccessRuleList,
    Error,
    { clientId: string; rules: ClientAccessRuleInput[] }
  >({
    mutationFn: ({ clientId, rules }) => api.replaceClientAccessRules(clientId, rules),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({ queryKey: ["clients"] });
      void client.invalidateQueries({
        queryKey: queryKeys.clientAccessRules(variables.clientId),
      });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteClient() {
  const client = useQueryClient();
  return useMutation<void, Error, { clientId: string }>({
    mutationFn: ({ clientId }) => api.deleteClient(clientId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.clients() });
      invalidateTenantAudit(client);
    },
  });
}

export function useGroups(org: MaybeRefOrGetter<string>): UseQueryReturnType<Page<Group>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.groups(toValue(org))),
    queryFn: () => api.listGroups(toValue(org)),
    staleTime: STALE.slow,
  });
}

export function useCreateGroup() {
  const client = useQueryClient();
  return useMutation<Group, Error, { org: string; body: CreateGroupRequest }>({
    mutationFn: ({ org, body }) => api.createGroup(org, body),
    onSuccess: (_group, variables) => {
      void client.invalidateQueries({ queryKey: queryKeys.groups(variables.org) });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteGroup() {
  const client = useQueryClient();
  return useMutation<void, Error, { org: string; groupId: string }>({
    mutationFn: ({ org, groupId }) => api.deleteGroup(org, groupId),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({ queryKey: queryKeys.groups(variables.org) });
      invalidateTenantAudit(client);
    },
  });
}

export function useGroupMembers(
  org: MaybeRefOrGetter<string>,
  groupId: MaybeRefOrGetter<string | null>,
): UseQueryReturnType<Page<string>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.groupMembers(toValue(org), toValue(groupId) ?? "none")),
    queryFn: () => api.listGroupMembers(toValue(org), toValue(groupId) ?? ""),
    enabled: computed(() => toValue(groupId) !== null),
    staleTime: STALE.fast,
  });
}

export function useAddGroupMember() {
  const client = useQueryClient();
  return useMutation<void, Error, { org: string; groupId: string; accountId: string }>({
    mutationFn: ({ org, groupId, accountId }) => api.addGroupMember(org, groupId, accountId),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({
        queryKey: queryKeys.groupMembers(variables.org, variables.groupId),
      });
      invalidateTenantAudit(client);
    },
  });
}

export function useRemoveGroupMember() {
  const client = useQueryClient();
  return useMutation<void, Error, { org: string; groupId: string; accountId: string }>({
    mutationFn: ({ org, groupId, accountId }) => api.removeGroupMember(org, groupId, accountId),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({
        queryKey: queryKeys.groupMembers(variables.org, variables.groupId),
      });
      invalidateTenantAudit(client);
    },
  });
}

export function useBindGroupRole() {
  const client = useQueryClient();
  return useMutation<void, Error, { org: string; groupId: string; roleId: string }>({
    mutationFn: ({ org, groupId, roleId }) => api.bindGroupRole(org, groupId, roleId),
    onSuccess: () => invalidateTenantAudit(client),
  });
}

export function useUnbindGroupRole() {
  const client = useQueryClient();
  return useMutation<void, Error, { org: string; groupId: string; roleId: string }>({
    mutationFn: ({ org, groupId, roleId }) => api.unbindGroupRole(org, groupId, roleId),
    onSuccess: () => invalidateTenantAudit(client),
  });
}

export function useMcpServers(): UseQueryReturnType<Page<McpServer>, Error> {
  return useQuery({
    queryKey: queryKeys.mcpServers(),
    queryFn: () => api.listMcpServers(),
    staleTime: STALE.slow,
  });
}

export function useCreateMcpServer() {
  const client = useQueryClient();
  return useMutation<McpServer, Error, CreateMcpServerRequest>({
    mutationFn: (body) => api.createMcpServer(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.mcpServers() });
      invalidateTenantAudit(client);
    },
  });
}

export function useUpdateMcpServer() {
  const client = useQueryClient();
  return useMutation<McpServer, Error, { name: string; body: McpServerRequest }>({
    mutationFn: ({ name, body }) => api.updateMcpServer(name, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.mcpServers() });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteMcpServer() {
  const client = useQueryClient();
  return useMutation<void, Error, { name: string }>({
    mutationFn: ({ name }) => api.deleteMcpServer(name),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.mcpServers() });
      invalidateTenantAudit(client);
    },
  });
}

export function useResources(): UseQueryReturnType<Page<ApiResource>, Error> {
  return useQuery({
    queryKey: queryKeys.resources(),
    queryFn: () => api.listResources(),
    staleTime: STALE.slow,
  });
}

export function useCreateResource() {
  const client = useQueryClient();
  return useMutation<ApiResource, Error, CreateApiResourceRequest>({
    mutationFn: (body) => api.createResource(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.resources() });
      invalidateTenantAudit(client);
    },
  });
}

export function useUpdateResource() {
  const client = useQueryClient();
  return useMutation<ApiResource, Error, { resourceId: string; body: UpdateApiResourceRequest }>({
    mutationFn: ({ resourceId, body }) => api.updateResource(resourceId, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.resources() });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteResource() {
  const client = useQueryClient();
  return useMutation<void, Error, { resourceId: string }>({
    mutationFn: ({ resourceId }) => api.deleteResource(resourceId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.resources() });
      invalidateTenantAudit(client);
    },
  });
}

export function useMembers(org: OrgRef): UseQueryReturnType<Page<Member>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.members(orgValue(org))),
    queryFn: () => api.listMembers(orgValue(org)),
    staleTime: STALE.slow,
  });
}

/**
 * The domains that admit their accounts to this org at sign-in (§6.2).
 *
 * Kept separate from the member list because it answers a different question — who may still join,
 * not who is already in — and because it changes on a different cadence.
 */
export function useOrgEmailDomains(
  org: OrgRef,
): UseQueryReturnType<Page<OrganizationEmailDomain>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.orgEmailDomains(orgValue(org))),
    queryFn: () => api.listOrgEmailDomains(orgValue(org)),
    staleTime: STALE.slow,
  });
}

export function useAddOrgEmailDomain(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<OrganizationEmailDomain, Error, AddOrgEmailDomainRequest>({
    mutationFn: (body) => api.addOrgEmailDomain(orgValue(org), body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.orgEmailDomains(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useRemoveOrgEmailDomain(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (domain) => api.removeOrgEmailDomain(orgValue(org), domain),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.orgEmailDomains(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

/** Pending invitations to the org; acceptance happens at the invited account's sign-in. */
export function useOrgInvitations(
  org: OrgRef,
): UseQueryReturnType<Page<OrganizationInvitation>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.orgInvitations(orgValue(org))),
    queryFn: () => api.listOrgInvitations(orgValue(org)),
    staleTime: STALE.slow,
  });
}

export function useCreateOrgInvitation(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<OrganizationInvitation, Error, CreateOrgInvitationRequest>({
    mutationFn: (body) => api.createOrgInvitation(orgValue(org), body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.orgInvitations(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useRevokeOrgInvitation(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (invitationId) => api.revokeOrgInvitation(orgValue(org), invitationId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.orgInvitations(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

/**
 * The tenant-wide account directory.
 *
 * The search term is part of the cache key, so switching searches does not show the previous
 * result set while the new one loads.
 */
export function useAccounts(
  search: MaybeRefOrGetter<string> = "",
): UseQueryReturnType<Page<AccountWithRoles>, Error> {
  const term = computed(() => toValue(search).trim());
  return useQuery({
    queryKey: computed(() => queryKeys.accounts(term.value)),
    queryFn: () => api.listAccounts({ query: term.value || undefined }),
    staleTime: STALE.slow,
  });
}

export function useCreateAccount() {
  const client = useQueryClient();
  return useMutation<AccountWithRoles, Error, CreateAccountRequest>({
    mutationFn: (body) => api.createAccount(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["accounts"], exact: false });
      invalidateTenantAudit(client);
    },
  });
}

export function useUpdateAccount() {
  const client = useQueryClient();
  return useMutation<AccountDetail, Error, { accountId: string; body: UpdateAccountRequest }>({
    mutationFn: ({ accountId, body }) => api.updateAccount(accountId, body),
    onSuccess: (_updated, { accountId }) => {
      void client.invalidateQueries({ queryKey: ["accounts"], exact: false });
      void client.invalidateQueries({ queryKey: queryKeys.account(accountId) });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteAccount() {
  const client = useQueryClient();
  return useMutation<
    import("@/api/types").AccountDeletion,
    Error,
    { accountId: string; confirm?: string }
  >({
    mutationFn: ({ accountId, confirm }) => api.deleteAccount(accountId, confirm),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["accounts"], exact: false });
      void client.invalidateQueries({ queryKey: queryKeys.usage() });
      invalidateTenantAudit(client);
    },
  });
}

/** The detail read for an edit form; disabled until a row names an account. */
export function useAccount(
  accountId: MaybeRefOrGetter<string | null>,
): UseQueryReturnType<AccountDetail, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.account(toValue(accountId) ?? "none")),
    queryFn: () => api.getAccount(toValue(accountId) ?? ""),
    enabled: computed(() => toValue(accountId) !== null),
    staleTime: STALE.fast,
  });
}

export function useTenantRoles(): UseQueryReturnType<Page<TenantRole>, Error> {
  return useQuery({
    queryKey: queryKeys.tenantRoles(),
    queryFn: () => api.listTenantRoles(),
    staleTime: STALE.slow,
  });
}

export function useCreateTenantRole() {
  const client = useQueryClient();
  return useMutation<TenantRole, Error, CreateTenantRoleRequest>({
    mutationFn: (body) => api.createTenantRole(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.tenantRoles() });
      invalidateTenantAudit(client);
    },
  });
}

export function useUpdateTenantRole() {
  const client = useQueryClient();
  return useMutation<
    TenantRole,
    Error,
    { roleId: string; body: UpdateTenantRoleRequest }
  >({
    mutationFn: ({ roleId, body }) => api.updateTenantRole(roleId, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.tenantRoles() });
      invalidateTenantAudit(client);
    },
  });
}

/**
 * Deleting a role also drops every assignment of it, so the account directory is stale as well.
 */
export function useDeleteTenantRole() {
  const client = useQueryClient();
  return useMutation<void, Error, { roleId: string }>({
    mutationFn: ({ roleId }) => api.deleteTenantRole(roleId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.tenantRoles() });
      void client.invalidateQueries({ queryKey: ["accounts"], exact: false });
      invalidateTenantAudit(client);
    },
  });
}

/**
 * Assignments have no endpoint of their own to list: the account row carries them. Every write
 * therefore refreshes the directory, which is where the users page reads a holder list from.
 */
export function useAssignAccountRole() {
  const client = useQueryClient();
  return useMutation<void, Error, { accountId: string; roleId: string }>({
    mutationFn: ({ accountId, roleId }) => api.assignAccountRole(accountId, roleId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["accounts"], exact: false });
    },
  });
}

export function useUnassignAccountRole() {
  const client = useQueryClient();
  return useMutation<void, Error, { accountId: string; roleId: string }>({
    mutationFn: ({ accountId, roleId }) => api.unassignAccountRole(accountId, roleId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["accounts"], exact: false });
    },
  });
}

/**
 * An account's live sessions, fetched only while its dialog is open.
 *
 * `enabled` keeps a closed dialog from costing anything; the cache key carries the account id so
 * switching users never shows the previous account's sessions while the new list loads.
 */
export function useAccountSessions(
  accountId: MaybeRefOrGetter<string | null>,
): UseQueryReturnType<Page<AccountSession>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.accountSessions(toValue(accountId) ?? "")),
    queryFn: () => api.listAccountSessions(toValue(accountId) ?? ""),
    enabled: computed(() => toValue(accountId) !== null),
    staleTime: STALE.fast,
  });
}

export function useRevokeAccountSession() {
  const client = useQueryClient();
  return useMutation<void, Error, { accountId: string; sessionId: string }>({
    mutationFn: ({ accountId, sessionId }) => api.revokeAccountSession(accountId, sessionId),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({
        queryKey: queryKeys.accountSessions(variables.accountId),
      });
      invalidateTenantAudit(client);
    },
  });
}

export function useRevokeAccountSessions() {
  const client = useQueryClient();
  return useMutation<RevokedSessions, Error, { accountId: string }>({
    mutationFn: ({ accountId }) => api.revokeAccountSessions(accountId),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({
        queryKey: queryKeys.accountSessions(variables.accountId),
      });
      invalidateTenantAudit(client);
    },
  });
}

/** The enrolled second factors, fetched only while an account's security dialog is open. */
export function useAccountSecurity(
  accountId: MaybeRefOrGetter<string | null>,
): UseQueryReturnType<AccountSecurity, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.accountSecurity(toValue(accountId) ?? "")),
    queryFn: () => api.getAccountSecurity(toValue(accountId) ?? ""),
    enabled: computed(() => toValue(accountId) !== null),
    staleTime: STALE.fast,
  });
}

export function useResetAccountMfa() {
  const client = useQueryClient();
  return useMutation<void, Error, { accountId: string }>({
    mutationFn: ({ accountId }) => api.resetAccountMfa(accountId),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({
        queryKey: queryKeys.accountSecurity(variables.accountId),
      });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteAccountPasskey() {
  const client = useQueryClient();
  return useMutation<void, Error, { accountId: string; passkeyId: string }>({
    mutationFn: ({ accountId, passkeyId }) => api.deleteAccountPasskey(accountId, passkeyId),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({
        queryKey: queryKeys.accountSecurity(variables.accountId),
      });
      invalidateTenantAudit(client);
    },
  });
}

export function useConnectors(): UseQueryReturnType<Page<Connector>, Error> {
  return useQuery({
    queryKey: queryKeys.connectors(),
    queryFn: () => api.listConnectors(),
    staleTime: STALE.slow,
  });
}

export function useCreateConnector() {
  const client = useQueryClient();
  return useMutation<Connector, Error, CreateConnectorRequest>({
    mutationFn: (body) => api.createConnector(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.connectors() });
      invalidateTenantAudit(client);
    },
  });
}

export function useUpdateConnector() {
  const client = useQueryClient();
  return useMutation<Connector, Error, { connectorId: string; body: UpdateConnectorRequest }>({
    mutationFn: ({ connectorId, body }) => api.updateConnector(connectorId, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.connectors() });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteConnector() {
  const client = useQueryClient();
  return useMutation<void, Error, { connectorId: string }>({
    mutationFn: ({ connectorId }) => api.deleteConnector(connectorId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.connectors() });
      invalidateTenantAudit(client);
    },
  });
}

/** Enterprise SSO providers: tenant-level configuration, ordered by slug server-side. */
export function useSsoConnectors(): UseQueryReturnType<Page<SsoConnector>, Error> {
  return useQuery({
    queryKey: queryKeys.ssoConnectors(),
    queryFn: () => api.listSsoConnectors(),
    staleTime: STALE.slow,
  });
}

export function useCreateSsoConnector() {
  const client = useQueryClient();
  return useMutation<SsoConnector, Error, CreateSsoConnectorRequest>({
    mutationFn: (body) => api.createSsoConnector(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.ssoConnectors() });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteSsoConnector() {
  const client = useQueryClient();
  return useMutation<void, Error, { connectorId: string }>({
    mutationFn: ({ connectorId }) => api.deleteSsoConnector(connectorId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.ssoConnectors() });
      invalidateTenantAudit(client);
    },
  });
}

export function useSignInExperience(): UseQueryReturnType<SignInExperience, Error> {
  return useQuery({
    queryKey: queryKeys.signInExperience(),
    queryFn: () => api.getSignInExperience(),
    staleTime: STALE.slow,
  });
}

export function useRateLimits(): UseQueryReturnType<RateLimits, Error> {
  return useQuery({
    queryKey: queryKeys.rateLimits(),
    // The status field is a live counter; a short stale time keeps the page honest.
    queryFn: () => api.getRateLimits(),
    staleTime: STALE.fast,
  });
}

export function useUpdateRateLimits() {
  const client = useQueryClient();
  return useMutation<RateLimits, Error, UpdateRateLimitsRequest>({
    mutationFn: (body) => api.updateRateLimits(body),
    onSuccess: (updated) => {
      client.setQueryData(queryKeys.rateLimits(), updated);
      invalidateTenantAudit(client);
    },
  });
}

/**
 * The patch is the answer, so it is written straight into the cache.
 *
 * A refetch would return the same object one round trip later; writing it now keeps every mounted
 * view of the switches consistent with what the server just accepted.
 */
export function useUpdateSignInExperience() {
  const client = useQueryClient();
  return useMutation<SignInExperience, Error, UpdateSignInExperienceRequest>({
    mutationFn: (body) => api.updateSignInExperience(body),
    onSuccess: (updated) => {
      client.setQueryData(queryKeys.signInExperience(), updated);
      invalidateTenantAudit(client);
    },
  });
}

export function useSignInCopy(): UseQueryReturnType<SignInCopy, Error> {
  return useQuery({
    queryKey: queryKeys.signInCopy(),
    queryFn: () => api.getSignInCopy(),
    staleTime: STALE.slow,
  });
}

/**
 * The patch answers with the whole document, so it is written straight into the cache: the edit is
 * a complete phrase set, and a refetch would only return the same object one round trip later.
 */
export function useUpdateSignInCopy() {
  const client = useQueryClient();
  return useMutation<SignInCopy, Error, UpdateSignInCopyRequest>({
    mutationFn: (body) => api.updateSignInCopy(body),
    onSuccess: (updated) => {
      client.setQueryData(queryKeys.signInCopy(), updated);
      invalidateTenantAudit(client);
    },
  });
}

/**
 * The mail copy is a list, so every write refetches it: a reset also flips `customized` and the
 * `updated_at` the row shows, which a single-object write-back would only guess at.
 */
export function useDeliveryConnector(
  channel: "email" | "sms",
): UseQueryReturnType<DeliveryConnector, Error> {
  return useQuery({
    queryKey: queryKeys.deliveryConnector(channel),
    queryFn: () => api.getDeliveryConnector(channel),
    staleTime: STALE.slow,
  });
}

export function useUpdateDeliveryConnector() {
  const client = useQueryClient();
  return useMutation<
    DeliveryConnector,
    Error,
    { channel: "email" | "sms"; body: UpdateDeliveryConnectorRequest }
  >({
    mutationFn: ({ channel, body }) => api.updateDeliveryConnector(channel, body),
    onSuccess: (_updated, { channel }) => {
      void client.invalidateQueries({ queryKey: queryKeys.deliveryConnector(channel) });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteDeliveryConnector() {
  const client = useQueryClient();
  return useMutation<void, Error, "email" | "sms">({
    mutationFn: (channel) => api.deleteDeliveryConnector(channel),
    onSuccess: (_result, channel) => {
      void client.invalidateQueries({ queryKey: queryKeys.deliveryConnector(channel) });
      invalidateTenantAudit(client);
    },
  });
}

export function useEmailTemplates(): UseQueryReturnType<Page<EmailTemplate>, Error> {
  return useQuery({
    queryKey: queryKeys.emailTemplates(),
    queryFn: () => api.listEmailTemplates(),
    staleTime: STALE.slow,
  });
}

export function useUpdateEmailTemplate() {
  const client = useQueryClient();
  return useMutation<EmailTemplate, Error, { purpose: string; body: UpdateEmailTemplateRequest }>({
    mutationFn: ({ purpose, body }) => api.updateEmailTemplate(purpose, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.emailTemplates() });
      invalidateTenantAudit(client);
    },
  });
}

export function useResetEmailTemplate() {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (purpose) => api.resetEmailTemplate(purpose),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.emailTemplates() });
      invalidateTenantAudit(client);
    },
  });
}

export function useMessageTemplates(
  channel?: MaybeRefOrGetter<"email" | "sms" | undefined>,
): UseQueryReturnType<Page<MessageTemplate>, Error> {
  const value = computed(() => (channel === undefined ? undefined : toValue(channel)));
  return useQuery({
    queryKey: computed(() => queryKeys.messageTemplates(value.value)),
    queryFn: () => api.listMessageTemplates(value.value),
    staleTime: STALE.slow,
  });
}

export function useUpdateMessageTemplate() {
  const client = useQueryClient();
  return useMutation<
    MessageTemplate,
    Error,
    { purpose: string; locale: string; body: UpdateMessageTemplateRequest }
  >({
    mutationFn: ({ purpose, locale, body }) => api.updateMessageTemplate(purpose, locale, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["message-templates"], exact: false });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteMessageTemplate() {
  const client = useQueryClient();
  return useMutation<void, Error, { purpose: string; locale: string }>({
    mutationFn: ({ purpose, locale }) => api.deleteMessageTemplate(purpose, locale),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["message-templates"], exact: false });
      invalidateTenantAudit(client);
    },
  });
}

export function useRestoreMessageTemplate() {
  const client = useQueryClient();
  return useMutation<MessageTemplate, Error, { purpose: string; locale: string }>({
    mutationFn: ({ purpose, locale }) => api.restoreMessageTemplate(purpose, locale),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["message-templates"], exact: false });
      invalidateTenantAudit(client);
    },
  });
}

/**
 * Webhook subscriptions are tenant configuration, like the sign-in switches.
 *
 * A mutation refetches the list because every write changes a row the page renders; the delivery
 * query is keyed by the hook so opening one subscriber's history never evicts another's.
 */
export function useWebhooks(): UseQueryReturnType<Page<Webhook>, Error> {
  return useQuery({
    queryKey: queryKeys.webhooks(),
    queryFn: () => api.listWebhooks(),
    staleTime: STALE.slow,
  });
}

export function useCreateWebhook() {
  const client = useQueryClient();
  return useMutation<CreatedWebhook, Error, CreateWebhookRequest>({
    mutationFn: (body) => api.createWebhook(body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.webhooks() });
      invalidateTenantAudit(client);
    },
  });
}

export function useUpdateWebhook() {
  const client = useQueryClient();
  return useMutation<Webhook, Error, { webhookId: string; body: UpdateWebhookRequest }>({
    mutationFn: ({ webhookId, body }) => api.updateWebhook(webhookId, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.webhooks() });
      invalidateTenantAudit(client);
    },
  });
}

export function useRotateWebhookSecret() {
  const client = useQueryClient();
  return useMutation<WebhookSecret, Error, { webhookId: string }>({
    mutationFn: ({ webhookId }) => api.rotateWebhookSecret(webhookId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.webhooks() });
      invalidateTenantAudit(client);
    },
  });
}

export function useDeleteWebhook() {
  const client = useQueryClient();
  return useMutation<void, Error, { webhookId: string }>({
    mutationFn: ({ webhookId }) => api.deleteWebhook(webhookId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.webhooks() });
      invalidateTenantAudit(client);
    },
  });
}

/** The recent outcomes of one subscription; disabled until the page names a hook. */
export function useWebhookDeliveries(
  webhookId: MaybeRefOrGetter<string | null>,
): UseQueryReturnType<Page<WebhookDelivery>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.webhookDeliveries(toValue(webhookId) ?? "none")),
    queryFn: () => api.listWebhookDeliveries(toValue(webhookId) ?? ""),
    enabled: computed(() => toValue(webhookId) !== null),
    staleTime: STALE.fast,
  });
}

export function useAgents(org: OrgRef): UseQueryReturnType<Page<Agent>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.agents(orgValue(org))),
    queryFn: () => api.listAgents(orgValue(org)),
    staleTime: STALE.slow,
  });
}

/**
 * Pause or resume a machine identity.
 *
 * This is the revocation path for an agent: the grant path refuses a non-`active` agent, so the
 * switch takes effect on the next token exchange rather than only in this table.
 */
export function useUpdateAgent(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<Agent, Error, { agentId: string; state: "active" | "disabled" }>({
    mutationFn: ({ agentId, state }) => api.updateAgent(orgValue(org), agentId, state),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.agents(orgValue(org)) });
      invalidateTenantAudit(client);
    },
  });
}

export function useGrants(org: OrgRef): UseQueryReturnType<Page<Grant>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.grants(orgValue(org))),
    queryFn: () => api.listGrants(orgValue(org)),
    staleTime: STALE.slow,
  });
}

export function useAudit(
  org: OrgRef,
  query: MaybeRefOrGetter<ListAuditQuery> = {},
  enabled: MaybeRefOrGetter<boolean> = true,
): UseQueryReturnType<AuditPage, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.audit(orgValue(org), toValue(query))),
    queryFn: () => api.listAudit(orgValue(org), toValue(query)),
    enabled,
    staleTime: STALE.fast,
  });
}

export function useTenantAudit(
  query: MaybeRefOrGetter<ListTenantAuditQuery> = {},
  enabled: MaybeRefOrGetter<boolean> = true,
): UseQueryReturnType<AuditPage, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.tenantAudit(toValue(query))),
    queryFn: () => api.listTenantAudit(toValue(query)),
    enabled,
    staleTime: STALE.fast,
  });
}

/**
 * Chain verification is a mutation, not a query: it is expensive server-side, it is triggered by a
 * deliberate click, and its answer is a verdict about a moment rather than a cached fact. Modelling
 * it as a query would make it silently re-run on every window focus.
 */
export function useVerifyAudit(org: OrgRef) {
  return useMutation<AuditIntegrity, Error, void>({
    mutationFn: () => api.verifyAudit(orgValue(org)),
  });
}

/** The delivery outbox: pending, retrying, and the messages it has stopped retrying. */
export function useDeliveryQueue() {
  return useQuery({
    queryKey: ["delivery-queue"],
    queryFn: () => api.deliveryQueue(),
  });
}

/** The tenant-level chain, which has no organization and its own verifier. */
export function useVerifyTenantAudit() {
  return useMutation<AuditIntegrity, Error, void>({
    mutationFn: () => api.verifyTenantAudit(),
  });
}

export function useAddMember(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<Member, Error, AddMemberRequest>({
    mutationFn: (body) => api.addMember(orgValue(org), body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.members(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useOrgRoles(org: OrgRef): UseQueryReturnType<Page<OrgRoleDetail>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.orgRoles(orgValue(org))),
    queryFn: () => api.listOrgRoles(orgValue(org)),
    staleTime: STALE.slow,
  });
}

export function useCreateOrgRole(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<OrgRoleDetail, Error, CreateOrgRoleRequest>({
    mutationFn: (body) => api.createOrgRole(orgValue(org), body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.orgRoles(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useUpdateOrgRole(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<OrgRoleDetail, Error, { roleId: string; body: UpdateOrgRoleRequest }>({
    mutationFn: ({ roleId, body }) => api.updateOrgRole(orgValue(org), roleId, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.orgRoles(orgValue(org)) });
      // The member dialog renders names and scopes from the same rows, so it is stale too.
      void client.invalidateQueries({ queryKey: ["member-roles", orgValue(org)], exact: false });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useDeleteOrgRole(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<void, Error, { roleId: string }>({
    mutationFn: ({ roleId }) => api.deleteOrgRole(orgValue(org), roleId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.orgRoles(orgValue(org)) });
      // Deleting a role removes every assignment of it.
      void client.invalidateQueries({ queryKey: ["member-roles", orgValue(org)], exact: false });
      invalidateAudit(client, orgValue(org));
    },
  });
}

/**
 * A single member's roles, fetched only while a dialog needs them.
 *
 * The API addresses assignments by member, so showing "who holds this role" would cost one request
 * per member. The Members page opens this on demand instead, and `enabled` keeps a closed dialog
 * from costing anything.
 */
export function useMemberRoles(
  org: OrgRef,
  accountId: MaybeRefOrGetter<string | null>,
): UseQueryReturnType<Page<OrgRoleDetail>, Error> {
  return useQuery({
    queryKey: computed(() => queryKeys.memberRoles(orgValue(org), toValue(accountId) ?? "")),
    queryFn: () => api.listMemberRoles(orgValue(org), toValue(accountId) ?? ""),
    enabled: computed(() => toValue(accountId) !== null),
    staleTime: STALE.slow,
  });
}

export function useAssignOrgRole(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<void, Error, { accountId: string } & AssignOrgRoleRequest>({
    mutationFn: ({ accountId, role_id }) => api.assignMemberRole(orgValue(org), accountId, { role_id }),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({
        queryKey: queryKeys.memberRoles(orgValue(org), variables.accountId),
      });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useUnassignOrgRole(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<void, Error, { accountId: string; roleId: string }>({
    mutationFn: ({ accountId, roleId }) => api.unassignMemberRole(orgValue(org), accountId, roleId),
    onSuccess: (_result, variables) => {
      void client.invalidateQueries({
        queryKey: queryKeys.memberRoles(orgValue(org), variables.accountId),
      });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useCreateAgent(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<Agent, Error, CreateAgentRequest>({
    mutationFn: (body) => api.createAgent(orgValue(org), body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.agents(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useRegisterAgentKey(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<Agent, Error, { agentId: string; body: RegisterAgentKeyRequest }>({
    mutationFn: ({ agentId, body }) => api.registerAgentKey(orgValue(org), agentId, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.agents(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useRevokeAgentKey(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<void, Error, { agentId: string; keyId: string }>({
    mutationFn: ({ agentId, keyId }) => api.revokeAgentKey(orgValue(org), agentId, keyId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.agents(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useCreateGrant(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<Grant, Error, CreateGrantRequest>({
    mutationFn: (body) => api.createGrant(orgValue(org), body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.grants(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

export function useRevokeGrant(org: OrgRef) {
  const client = useQueryClient();
  return useMutation<void, Error, string>({
    mutationFn: (grantId) => api.revokeGrant(orgValue(org), grantId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.grants(orgValue(org)) });
      invalidateAudit(client, orgValue(org));
    },
  });
}

/**
 * Every write also appends an audit event (§8.3), so a stale audit list is a stale *claim*. Refresh
 * the first page only — older pages are history and cannot change.
 */
function invalidateAudit(client: ReturnType<typeof useQueryClient>, org: string): void {
  void client.invalidateQueries({ queryKey: ["audit", org], exact: false });
}

/** Client writes are tenant-level, so every org's audit view and the tenant audit log may have gained an entry. */
function invalidateTenantAudit(client: ReturnType<typeof useQueryClient>): void {
  void client.invalidateQueries({ queryKey: ["audit"], exact: false });
  void client.invalidateQueries({ queryKey: ["tenant-audit"], exact: false });
}
