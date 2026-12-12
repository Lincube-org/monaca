import { ApiError, type MonacaApi } from "./contract";
import type {
  AccountWithRoles,
  CustomFieldDefinition,
  CreateCustomFieldRequest,
  WorkloadTrust,
  CreateWorkloadTrustRequest,
  AccountDeletion,
  AccountDetail,
  AccountSession,
  AccountSecurity,
  AddMemberRequest,
  AddOrgEmailDomainRequest,
  Agent,
  DeliveryQueue,
  ApiResource,
  AssignOrgRoleRequest,
  AuditIntegrity,
  AuditPage,
  Client,
  ClientAccessRuleInput,
  ClientAccessRuleList,
  ClientSecret,
  CreateGroupRequest,
  CreateMcpServerRequest,
  Group,
  McpServer,
  McpServerRequest,
  Connector,
  CreateAccountRequest,
  CreateAgentRequest,
  CreateApiResourceRequest,
  CreateClientRequest,
  CreateConnectorRequest,
  CreateTenantDomainRequest,
  TenantDomain,
  TenantDomainAction,
  CreateGrantRequest,
  CreateOrganizationRequest,
  CreateOrgInvitationRequest,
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
  ApiKey,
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
  LdapConnector,
  ListAccountsQuery,
  ListAuditQuery,
  ListTenantAuditQuery,
  Member,
  MessageTemplate,
  Organization,
  OrganizationEmailDomain,
  OrganizationInvitation,
  OrgRoleDetail,
  Page,
  ProblemDetails,
  RateLimits,
  RegisterAgentKeyRequest,
  RevokedSessions,
  SessionInfo,
  SignInCopy,
  SignInExperience,
  SsoConnector,
  Tenant,
  TenantRole,
  UpdateAccountRequest,
  UpdateApiResourceRequest,
  UpdateClientRequest,
  UpdateDeliveryConnectorRequest,
  UpdateEmailTemplateRequest,
  UpdateMessageTemplateRequest,
  UpdateOrganizationRequest,
  UpdateOrgRoleRequest,
  UpdateRateLimitsRequest,
  UpdateSignInCopyRequest,
  UpdateSignInExperienceRequest,
  UpdateTenantRequest,
  UpdateTenantRoleRequest,
  UpdateUsageRequest,
  UpdateWebhookRequest,
  Usage,
  Webhook,
  WebhookDelivery,
  WebhookSecret,
} from "./types";

/**
 * The real client: `/bff/api/*` on the gateway (docs/contracts/m0.md §9).
 *
 * Every call carries the session cookie and nothing else. The BFF holds the access token, refreshes
 * it when it has under 30 s left, and attaches it — so a browser token never exists and there is
 * nothing here to leak. A 401 means the session is gone, which is why `ApiError.isUnauthenticated`
 * exists: the shell turns that into a sign-in prompt rather than a retry button.
 */
const BFF_PREFIX = "/bff/api";

/** A GET whose body is not JSON — the NDJSON export. Errors still surface as problem+json. */
async function exportRaw(path: string): Promise<string> {
  const response = await fetch(`${BFF_PREFIX}${path}`, {
    credentials: "same-origin",
    headers: { Accept: "application/x-ndjson" },
  });
  if (!response.ok) {
    const problem = (await response.json().catch(() => undefined)) as ProblemDetails | undefined;
    throw new ApiError(problem?.title ?? "The export failed", {
      status: response.status,
      problem: problem ?? {
        type: "about:blank",
        title: "The export failed",
        status: response.status,
        detail: "",
      },
    });
  }
  return response.text();
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${BFF_PREFIX}${path}`, {
      ...init,
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        ...(init?.body === undefined ? {} : { "Content-Type": "application/json" }),
        ...init?.headers,
      },
    });
  } catch (cause) {
    // A transport failure is not an HTTP status; say so plainly instead of inventing a 0.
    throw new ApiError("The gateway is unreachable", {
      status: 0,
      problem: { type: "about:blank", title: "The gateway is unreachable", status: 0, detail: String(cause) },
    });
  }

  if (response.status === 204) return undefined as T;

  if (!response.ok) {
    const problem = await readProblem(response);
    throw new ApiError(problem.title, { status: response.status, problem });
  }

  return (await response.json()) as T;
}

async function readProblem(response: Response): Promise<ProblemDetails> {
  const fallback: ProblemDetails = {
    type: "about:blank",
    title: response.statusText || `Request failed with ${response.status}`,
    status: response.status,
  };
  try {
    const body = (await response.json()) as Partial<ProblemDetails>;
    return { ...fallback, ...body };
  } catch {
    // A non-JSON error body (a proxy's HTML error page, most often) keeps the status and title.
    return fallback;
  }
}

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded.length > 0 ? `?${encoded}` : "";
}

export const httpApi: MonacaApi = {
  getSession(): Promise<SessionInfo> {
    return request<SessionInfo>("/session");
  },

  getTenant(): Promise<Tenant> {
    return request<Tenant>("/tenant");
  },

  updateTenant(body: UpdateTenantRequest): Promise<Tenant> {
    return request<Tenant>("/tenant", { method: "PATCH", body: JSON.stringify(body) });
  },

  getUsage(): Promise<Usage> {
    return request<Usage>("/usage");
  },

  updateUsage(body: UpdateUsageRequest): Promise<Usage> {
    return request<Usage>("/usage", { method: "PATCH", body: JSON.stringify(body) });
  },

  listOrganizations(): Promise<Page<Organization>> {
    return request<Page<Organization>>("/orgs");
  },

  createOrganization(body: CreateOrganizationRequest): Promise<Organization> {
    return request<Organization>("/orgs", { method: "POST", body: JSON.stringify(body) });
  },

  updateOrganization(organizationId: string, body: UpdateOrganizationRequest): Promise<Organization> {
    return request<Organization>(`/orgs/${encodeURIComponent(organizationId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  listClients(): Promise<Page<Client>> {
    return request<Page<Client>>("/clients");
  },

  createClient(body: CreateClientRequest): Promise<CreatedClient> {
    return request<CreatedClient>("/clients", { method: "POST", body: JSON.stringify(body) });
  },

  updateClient(clientId: string, body: UpdateClientRequest): Promise<Client> {
    return request<Client>(`/clients/${encodeURIComponent(clientId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  rotateClientSecret(clientId: string): Promise<ClientSecret> {
    return request<ClientSecret>(`/clients/${encodeURIComponent(clientId)}/secret`, { method: "POST" });
  },

  deleteClient(clientId: string): Promise<void> {
    return request<void>(`/clients/${encodeURIComponent(clientId)}`, { method: "DELETE" });
  },

  listClientAccessRules(clientId: string): Promise<ClientAccessRuleList> {
    return request<ClientAccessRuleList>(
      `/clients/${encodeURIComponent(clientId)}/access-rules`,
    );
  },

  replaceClientAccessRules(
    clientId: string,
    rules: ClientAccessRuleInput[],
  ): Promise<ClientAccessRuleList> {
    return request<ClientAccessRuleList>(
      `/clients/${encodeURIComponent(clientId)}/access-rules`,
      { method: "PUT", body: JSON.stringify({ rules }) },
    );
  },

  listGroups(org: string): Promise<Page<Group>> {
    return request<Page<Group>>(`/orgs/${encodeURIComponent(org)}/groups`);
  },

  createGroup(org: string, body: CreateGroupRequest): Promise<Group> {
    return request<Group>(`/orgs/${encodeURIComponent(org)}/groups`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  deleteGroup(org: string, groupId: string): Promise<void> {
    return request<void>(
      `/orgs/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}`,
      { method: "DELETE" },
    );
  },

  listGroupMembers(org: string, groupId: string): Promise<Page<string>> {
    return request<Page<string>>(
      `/orgs/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}/members`,
    );
  },

  addGroupMember(org: string, groupId: string, accountId: string): Promise<void> {
    return request<void>(
      `/orgs/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(accountId)}`,
      { method: "PUT" },
    );
  },

  removeGroupMember(org: string, groupId: string, accountId: string): Promise<void> {
    return request<void>(
      `/orgs/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(accountId)}`,
      { method: "DELETE" },
    );
  },

  bindGroupRole(org: string, groupId: string, roleId: string): Promise<void> {
    return request<void>(
      `/orgs/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}/roles/${encodeURIComponent(roleId)}`,
      { method: "PUT" },
    );
  },

  unbindGroupRole(org: string, groupId: string, roleId: string): Promise<void> {
    return request<void>(
      `/orgs/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}/roles/${encodeURIComponent(roleId)}`,
      { method: "DELETE" },
    );
  },

  listMcpServers(): Promise<Page<McpServer>> {
    return request<Page<McpServer>>("/mcp-servers");
  },

  createMcpServer(body: CreateMcpServerRequest): Promise<McpServer> {
    return request<McpServer>("/mcp-servers", { method: "POST", body: JSON.stringify(body) });
  },

  updateMcpServer(name: string, body: McpServerRequest): Promise<McpServer> {
    return request<McpServer>(`/mcp-servers/${encodeURIComponent(name)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  deleteMcpServer(name: string): Promise<void> {
    return request<void>(`/mcp-servers/${encodeURIComponent(name)}`, { method: "DELETE" });
  },

  listResources(): Promise<Page<ApiResource>> {
    return request<Page<ApiResource>>("/resources");
  },

  createResource(body: CreateApiResourceRequest): Promise<ApiResource> {
    return request<ApiResource>("/resources", { method: "POST", body: JSON.stringify(body) });
  },

  updateResource(resourceId: string, body: UpdateApiResourceRequest): Promise<ApiResource> {
    return request<ApiResource>(`/resources/${encodeURIComponent(resourceId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  deleteResource(resourceId: string): Promise<void> {
    return request<void>(`/resources/${encodeURIComponent(resourceId)}`, { method: "DELETE" });
  },

  listAccounts(params: ListAccountsQuery = {}): Promise<Page<AccountWithRoles>> {
    return request<Page<AccountWithRoles>>(
      `/accounts${query({ query: params.query, limit: params.limit })}`,
    );
  },

  createAccount(body: CreateAccountRequest): Promise<AccountWithRoles> {
    return request<AccountWithRoles>("/accounts", { method: "POST", body: JSON.stringify(body) });
  },

  getAccount(accountId: string): Promise<AccountDetail> {
    return request<AccountDetail>(`/accounts/${encodeURIComponent(accountId)}`);
  },

  updateAccount(accountId: string, body: UpdateAccountRequest): Promise<AccountDetail> {
    return request<AccountDetail>(`/accounts/${encodeURIComponent(accountId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  deleteAccount(accountId: string, confirm?: string): Promise<AccountDeletion> {
    return request<AccountDeletion>(
      `/accounts/${encodeURIComponent(accountId)}${query({ confirm })}`,
      { method: "DELETE" },
    );
  },

  listTenantRoles(): Promise<Page<TenantRole>> {
    return request<Page<TenantRole>>("/roles");
  },

  createTenantRole(body: CreateTenantRoleRequest): Promise<TenantRole> {
    return request<TenantRole>("/roles", { method: "POST", body: JSON.stringify(body) });
  },

  updateTenantRole(roleId: string, body: UpdateTenantRoleRequest): Promise<TenantRole> {
    return request<TenantRole>(`/roles/${encodeURIComponent(roleId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  deleteTenantRole(roleId: string): Promise<void> {
    return request<void>(`/roles/${encodeURIComponent(roleId)}`, { method: "DELETE" });
  },

  assignAccountRole(accountId: string, roleId: string): Promise<void> {
    return request<void>(
      `/accounts/${encodeURIComponent(accountId)}/roles/${encodeURIComponent(roleId)}`,
      { method: "POST" },
    );
  },

  unassignAccountRole(accountId: string, roleId: string): Promise<void> {
    return request<void>(
      `/accounts/${encodeURIComponent(accountId)}/roles/${encodeURIComponent(roleId)}`,
      { method: "DELETE" },
    );
  },

  listAccountSessions(accountId: string): Promise<Page<AccountSession>> {
    return request<Page<AccountSession>>(`/accounts/${encodeURIComponent(accountId)}/sessions`);
  },

  revokeAccountSession(accountId: string, sessionId: string): Promise<void> {
    return request<void>(
      `/accounts/${encodeURIComponent(accountId)}/sessions/${encodeURIComponent(sessionId)}`,
      { method: "DELETE" },
    );
  },

  revokeAccountSessions(accountId: string): Promise<RevokedSessions> {
    return request<RevokedSessions>(`/accounts/${encodeURIComponent(accountId)}/sessions`, {
      method: "DELETE",
    });
  },

  getAccountSecurity(accountId: string): Promise<AccountSecurity> {
    return request<AccountSecurity>(`/accounts/${encodeURIComponent(accountId)}/security`);
  },

  resetAccountMfa(accountId: string): Promise<void> {
    return request<void>(`/accounts/${encodeURIComponent(accountId)}/mfa`, {
      method: "DELETE",
    });
  },

  deleteAccountPasskey(accountId: string, passkeyId: string): Promise<void> {
    return request<void>(
      `/accounts/${encodeURIComponent(accountId)}/passkeys/${encodeURIComponent(passkeyId)}`,
      { method: "DELETE" },
    );
  },

  listConnectors(): Promise<Page<Connector>> {
    return request<Page<Connector>>("/connectors");
  },

  createConnector(body: CreateConnectorRequest): Promise<Connector> {
    return request<Connector>("/connectors", { method: "POST", body: JSON.stringify(body) });
  },

  updateConnector(connectorId: string, body: UpdateConnectorRequest): Promise<Connector> {
    return request<Connector>(`/connectors/${encodeURIComponent(connectorId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  deleteConnector(connectorId: string): Promise<void> {
    return request<void>(`/connectors/${encodeURIComponent(connectorId)}`, { method: "DELETE" });
  },

  getDeliveryConnector(channel: "email" | "sms"): Promise<DeliveryConnector> {
    return request<DeliveryConnector>(`/${channel}-connector`);
  },

  updateDeliveryConnector(
    channel: "email" | "sms",
    body: UpdateDeliveryConnectorRequest,
  ): Promise<DeliveryConnector> {
    return request<DeliveryConnector>(`/${channel}-connector`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  deleteDeliveryConnector(channel: "email" | "sms"): Promise<void> {
    return request<void>(`/${channel}-connector`, { method: "DELETE" });
  },

  listSsoConnectors(): Promise<Page<SsoConnector>> {
    return request<Page<SsoConnector>>("/sso-connectors");
  },

  createSsoConnector(body: CreateSsoConnectorRequest): Promise<SsoConnector> {
    return request<SsoConnector>("/sso-connectors", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  deleteSsoConnector(connectorId: string): Promise<void> {
    return request<void>(`/sso-connectors/${encodeURIComponent(connectorId)}`, {
      method: "DELETE",
    });
  },

  getSignInExperience(): Promise<SignInExperience> {
    return request<SignInExperience>("/sign-in-experience");
  },

  updateSignInExperience(body: UpdateSignInExperienceRequest): Promise<SignInExperience> {
    return request<SignInExperience>("/sign-in-experience", {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  getRateLimits(): Promise<RateLimits> {
    return request<RateLimits>("/rate-limits");
  },

  updateRateLimits(body: UpdateRateLimitsRequest): Promise<RateLimits> {
    return request<RateLimits>("/rate-limits", {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  getSignInCopy(): Promise<SignInCopy> {
    return request<SignInCopy>("/sign-in-copy");
  },

  updateSignInCopy(body: UpdateSignInCopyRequest): Promise<SignInCopy> {
    return request<SignInCopy>("/sign-in-copy", {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  listEmailTemplates(): Promise<Page<EmailTemplate>> {
    return request<Page<EmailTemplate>>("/email-templates");
  },

  updateEmailTemplate(purpose: string, body: UpdateEmailTemplateRequest): Promise<EmailTemplate> {
    return request<EmailTemplate>(`/email-templates/${encodeURIComponent(purpose)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  resetEmailTemplate(purpose: string): Promise<void> {
    return request<void>(`/email-templates/${encodeURIComponent(purpose)}`, {
      method: "DELETE",
    });
  },

  listMessageTemplates(channel?: "email" | "sms"): Promise<Page<MessageTemplate>> {
    return request<Page<MessageTemplate>>(
      `/message-templates${query({ channel })}`,
    );
  },

  updateMessageTemplate(
    purpose: string,
    locale: string,
    body: UpdateMessageTemplateRequest,
  ): Promise<MessageTemplate> {
    return request<MessageTemplate>(
      `/message-templates/${encodeURIComponent(purpose)}/${encodeURIComponent(locale)}`,
      { method: "PATCH", body: JSON.stringify(body) },
    );
  },

  deleteMessageTemplate(purpose: string, locale: string): Promise<void> {
    return request<void>(
      `/message-templates/${encodeURIComponent(purpose)}/${encodeURIComponent(locale)}`,
      { method: "DELETE" },
    );
  },

  restoreMessageTemplate(purpose: string, locale: string): Promise<MessageTemplate> {
    return request<MessageTemplate>(
      `/message-templates/${encodeURIComponent(purpose)}/${encodeURIComponent(locale)}/restore`,
      { method: "POST" },
    );
  },

  listTenantDomains(): Promise<Page<TenantDomain>> {
    return request<Page<TenantDomain>>("/tenant-domains");
  },

  createTenantDomain(body: CreateTenantDomainRequest): Promise<TenantDomain> {
    return request<TenantDomain>("/tenant-domains", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  tenantDomainAction(host: string, action: TenantDomainAction): Promise<TenantDomain> {
    return request<TenantDomain>("/tenant-domains/" + encodeURIComponent(host) + "/" + action, {
      method: "POST",
    });
  },

  deleteTenantDomain(host: string): Promise<void> {
    return request<void>("/tenant-domains/" + encodeURIComponent(host), { method: "DELETE" });
  },
  listHooks(): Promise<Page<Hook>> {
    return request<Page<Hook>>("/hooks");
  },

  createHook(body: CreateHookRequest): Promise<CreatedHook> {
    return request<CreatedHook>("/hooks", { method: "POST", body: JSON.stringify(body) });
  },

  updateHook(hook: string, body: Partial<CreateHookRequest>): Promise<Hook> {
    return request<Hook>(`/hooks/${encodeURIComponent(hook)}`, { method: "PATCH", body: JSON.stringify(body) });
  },

  deleteHook(hook: string): Promise<void> {
    return request<void>(`/hooks/${encodeURIComponent(hook)}`, { method: "DELETE" });
  },

  listWorkloadTrust(): Promise<Page<WorkloadTrust>> {
    return request<Page<WorkloadTrust>>("/workload-trust");
  },

  createWorkloadTrust(body: CreateWorkloadTrustRequest): Promise<WorkloadTrust> {
    return request<WorkloadTrust>("/workload-trust", { method: "POST", body: JSON.stringify(body) });
  },

  deleteWorkloadTrust(id: string): Promise<void> {
    return request<void>(`/workload-trust/${encodeURIComponent(id)}`, { method: "DELETE" });
  },

  listCustomFields(): Promise<Page<CustomFieldDefinition>> {
    return request<Page<CustomFieldDefinition>>("/custom-fields");
  },

  createCustomField(body: CreateCustomFieldRequest): Promise<CustomFieldDefinition> {
    return request<CustomFieldDefinition>("/custom-fields", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  deleteCustomField(key: string): Promise<void> {
    return request<void>(`/custom-fields/${encodeURIComponent(key)}`, { method: "DELETE" });
  },

  async getSamlSpKey(): Promise<SamlSpKey | null> {
    try {
      return await request<SamlSpKey>("/saml/sp-key");
    } catch (error) {
      // 404 is the ordinary state before an operator uploads anything, not a failure to show.
      if (error instanceof ApiError && error.status === 404) return null;
      throw error;
    }
  },

  async putSamlSpKey(body: PutSamlSpKeyRequest): Promise<void> {
    await request<unknown>("/saml/sp-key", { method: "PUT", body: JSON.stringify(body) });
  },

  listSamlConnectors(): Promise<Page<SamlConnector>> {
    return request<Page<SamlConnector>>("/saml-connectors");
  },

  createSamlConnector(body: CreateSamlConnectorRequest): Promise<SamlConnector> {
    return request<SamlConnector>("/saml-connectors", { method: "POST", body: JSON.stringify(body) });
  },

  deleteSamlConnector(connector: string): Promise<void> {
    return request<void>(`/saml-connectors/${encodeURIComponent(connector)}`, { method: "DELETE" });
  },

  listSigningKeys(): Promise<Page<SigningKey>> {
    return request<Page<SigningKey>>("/signing-keys");
  },

  rotateSigningKey(overlapSecs?: number): Promise<SigningKey> {
    return request<SigningKey>("/signing-keys/rotate", {
      method: "POST",
      body: JSON.stringify(overlapSecs === undefined ? {} : { overlap_secs: overlapSecs }),
    });
  },

  retireSigningKey(kid: string): Promise<void> {
    return request<void>(`/signing-keys/${encodeURIComponent(kid)}/retire`, { method: "POST" });
  },

  listApiKeys(): Promise<Page<ApiKey>> {
    return request<Page<ApiKey>>("/api-keys");
  },

  createApiKey(body: CreateApiKeyRequest): Promise<CreatedApiKey> {
    return request<CreatedApiKey>("/api-keys", { method: "POST", body: JSON.stringify(body) });
  },

  revokeApiKey(key: string): Promise<void> {
    return request<void>(`/api-keys/${encodeURIComponent(key)}`, { method: "DELETE" });
  },

  listLdapConnectors(): Promise<Page<LdapConnector>> {
    return request<Page<LdapConnector>>("/ldap-connectors");
  },

  createLdapConnector(body: CreateLdapConnectorRequest): Promise<LdapConnector> {
    return request<LdapConnector>("/ldap-connectors", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  updateLdapConnector(connector: string, body: Partial<CreateLdapConnectorRequest>): Promise<LdapConnector> {
    return request<LdapConnector>(`/ldap-connectors/${encodeURIComponent(connector)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  deleteLdapConnector(connector: string): Promise<void> {
    return request<void>(`/ldap-connectors/${encodeURIComponent(connector)}`, { method: "DELETE" });
  },

  listWebhooks(): Promise<Page<Webhook>> {
    return request<Page<Webhook>>("/webhooks");
  },

  createWebhook(body: CreateWebhookRequest): Promise<CreatedWebhook> {
    return request<CreatedWebhook>("/webhooks", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  updateWebhook(webhookId: string, body: UpdateWebhookRequest): Promise<Webhook> {
    return request<Webhook>(`/webhooks/${encodeURIComponent(webhookId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  rotateWebhookSecret(webhookId: string): Promise<WebhookSecret> {
    return request<WebhookSecret>(`/webhooks/${encodeURIComponent(webhookId)}/secret`, {
      method: "POST",
    });
  },

  deleteWebhook(webhookId: string): Promise<void> {
    return request<void>(`/webhooks/${encodeURIComponent(webhookId)}`, { method: "DELETE" });
  },

  listWebhookDeliveries(webhookId: string): Promise<Page<WebhookDelivery>> {
    return request<Page<WebhookDelivery>>(
      `/webhooks/${encodeURIComponent(webhookId)}/deliveries`,
    );
  },

  listMembers(org: string): Promise<Page<Member>> {
    return request<Page<Member>>(`/orgs/${encodeURIComponent(org)}/members`);
  },

  addMember(org: string, body: AddMemberRequest): Promise<Member> {
    return request<Member>(`/orgs/${encodeURIComponent(org)}/members`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  listOrgEmailDomains(org: string): Promise<Page<OrganizationEmailDomain>> {
    return request<Page<OrganizationEmailDomain>>(`/orgs/${encodeURIComponent(org)}/email-domains`);
  },

  addOrgEmailDomain(org: string, body: AddOrgEmailDomainRequest): Promise<OrganizationEmailDomain> {
    return request<OrganizationEmailDomain>(`/orgs/${encodeURIComponent(org)}/email-domains`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  removeOrgEmailDomain(org: string, domain: string): Promise<void> {
    return request<void>(
      `/orgs/${encodeURIComponent(org)}/email-domains/${encodeURIComponent(domain)}`,
      { method: "DELETE" },
    );
  },

  listOrgInvitations(org: string): Promise<Page<OrganizationInvitation>> {
    return request<Page<OrganizationInvitation>>(`/orgs/${encodeURIComponent(org)}/invitations`);
  },

  createOrgInvitation(
    org: string,
    body: CreateOrgInvitationRequest,
  ): Promise<OrganizationInvitation> {
    return request<OrganizationInvitation>(`/orgs/${encodeURIComponent(org)}/invitations`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  revokeOrgInvitation(org: string, invitationId: string): Promise<void> {
    return request<void>(
      `/orgs/${encodeURIComponent(org)}/invitations/${encodeURIComponent(invitationId)}`,
      { method: "DELETE" },
    );
  },

  listOrgRoles(org: string): Promise<Page<OrgRoleDetail>> {
    return request<Page<OrgRoleDetail>>(`/orgs/${encodeURIComponent(org)}/roles`);
  },

  createOrgRole(org: string, body: CreateOrgRoleRequest): Promise<OrgRoleDetail> {
    return request<OrgRoleDetail>(`/orgs/${encodeURIComponent(org)}/roles`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  updateOrgRole(org: string, roleId: string, body: UpdateOrgRoleRequest): Promise<OrgRoleDetail> {
    return request<OrgRoleDetail>(
      `/orgs/${encodeURIComponent(org)}/roles/${encodeURIComponent(roleId)}`,
      { method: "PATCH", body: JSON.stringify(body) },
    );
  },

  deleteOrgRole(org: string, roleId: string): Promise<void> {
    return request<void>(`/orgs/${encodeURIComponent(org)}/roles/${encodeURIComponent(roleId)}`, {
      method: "DELETE",
    });
  },

  listMemberRoles(org: string, accountId: string): Promise<Page<OrgRoleDetail>> {
    return request<Page<OrgRoleDetail>>(
      `/orgs/${encodeURIComponent(org)}/members/${encodeURIComponent(accountId)}/roles`,
    );
  },

  assignMemberRole(org: string, accountId: string, body: AssignOrgRoleRequest): Promise<void> {
    return request<void>(
      `/orgs/${encodeURIComponent(org)}/members/${encodeURIComponent(accountId)}/roles`,
      { method: "POST", body: JSON.stringify(body) },
    );
  },

  unassignMemberRole(org: string, accountId: string, roleId: string): Promise<void> {
    return request<void>(
      `/orgs/${encodeURIComponent(org)}/members/${encodeURIComponent(accountId)}/roles/${encodeURIComponent(roleId)}`,
      { method: "DELETE" },
    );
  },

  listAgents(org: string): Promise<Page<Agent>> {
    return request<Page<Agent>>(`/orgs/${encodeURIComponent(org)}/agents`);
  },

  updateAgent(org: string, agentId: string, state: "active" | "disabled"): Promise<Agent> {
    return request<Agent>(`/orgs/${encodeURIComponent(org)}/agents/${encodeURIComponent(agentId)}`, {
      method: "PATCH",
      body: JSON.stringify({ state }),
    });
  },

  createAgent(org: string, body: CreateAgentRequest): Promise<Agent> {
    return request<Agent>(`/orgs/${encodeURIComponent(org)}/agents`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  registerAgentKey(org: string, agentId: string, body: RegisterAgentKeyRequest): Promise<Agent> {
    // The server answers with the created key object (§6.2); the page needs the agent, so this
    // re-reads the agent. One extra round trip on a rare action buys a consistent shape.
    return request<unknown>(
      `/orgs/${encodeURIComponent(org)}/agents/${encodeURIComponent(agentId)}/keys`,
      { method: "POST", body: JSON.stringify(body) },
    ).then(() => request<Agent>(`/orgs/${encodeURIComponent(org)}/agents/${encodeURIComponent(agentId)}`));
  },

  revokeAgentKey(org: string, agentId: string, keyId: string): Promise<void> {
    return request<void>(
      `/orgs/${encodeURIComponent(org)}/agents/${encodeURIComponent(agentId)}/keys/${encodeURIComponent(keyId)}`,
      { method: "DELETE" },
    );
  },

  listGrants(org: string): Promise<Page<Grant>> {
    return request<Page<Grant>>(`/orgs/${encodeURIComponent(org)}/grants`);
  },

  createGrant(org: string, body: CreateGrantRequest): Promise<Grant> {
    return request<Grant>(`/orgs/${encodeURIComponent(org)}/grants`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  revokeGrant(org: string, grantId: string): Promise<void> {
    return request<void>(`/orgs/${encodeURIComponent(org)}/grants/${encodeURIComponent(grantId)}`, {
      method: "DELETE",
    });
  },

  listAudit(org: string, params: ListAuditQuery = {}): Promise<AuditPage> {
    return request<AuditPage>(
      `/orgs/${encodeURIComponent(org)}/audit${query({
        limit: params.limit,
        before: params.before,
        grant_id: params.grant_id,
        jti: params.jti,
        action: params.action,
      })}`,
    );
  },

  listTenantAudit(params: ListTenantAuditQuery = {}): Promise<AuditPage> {
    return request<AuditPage>(
      `/audit${query({
        limit: params.limit,
        before: params.before,
        action: params.action,
        action_prefix: params.action_prefix,
        actor: params.actor,
        subject: params.subject,
        from: params.from,
        to: params.to,
      })}`,
    );
  },

  /**
   * The chain as NDJSON, for independent verification.
   *
   * The console can show a verdict; only the reader can check it. That takes the data out of the
   * product, so an export is not a convenience — it is what makes "anyone can re-verify" true.
   */
  async exportAudit(org: string, from?: number, to?: number): Promise<string> {
    return exportRaw(`/orgs/${encodeURIComponent(org)}/audit/export${query({ from, to })}`);
  },

  async exportTenantAudit(from?: number, to?: number): Promise<string> {
    return exportRaw(`/audit/export${query({ from, to })}`);
  },

  /** The tenant-level chain: events that belong to no organization. */
  verifyTenantAudit(from?: number, to?: number): Promise<AuditIntegrity> {
    return request<AuditIntegrity>(`/audit/verify${query({ from, to })}`);
  },
  deliveryQueue(): Promise<DeliveryQueue> {
    return request<DeliveryQueue>("/delivery/queue");
  },

  verifyAudit(org: string, from?: number, to?: number): Promise<AuditIntegrity> {
    return request<AuditIntegrity>(
      `/orgs/${encodeURIComponent(org)}/audit/verify${query({ from, to })}`,
    );
  },
};
