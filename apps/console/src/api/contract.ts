import type {
  AccountWithRoles,
  CustomFieldDefinition,
  CreateCustomFieldRequest,
  WorkloadTrust,
  CreateWorkloadTrustRequest,
  CreateTenantDomainRequest,
  TenantDomain,
  TenantDomainAction,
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
  Connector,
  CreateAccountRequest,
  CreateAgentRequest,
  CreateApiResourceRequest,
  CreateClientRequest,
  CreateConnectorRequest,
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
  Group,
  CreateGroupRequest,
  CreateMcpServerRequest,
  McpServer,
  McpServerRequest,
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
 * The management API, as the pages see it.
 *
 * One interface, two implementations (`client.ts` for the gateway, `mock.ts` for stage 0). Pages
 * depend on this and never on either — that is the whole point: when the server lands, the only
 * change is which object `api` is bound to.
 *
 * Paths are relative on purpose. The BFF rewrites `/bff/api/*` to `{MONACA_SERVER_URL}/v1/*` and
 * attaches the session's bearer token, so the browser never holds a token and never learns the
 * server's address (§9). `org` is an org **slug**, not an id — `/v1` has no `/t/{tenant}` prefix
 * because the tenant comes from the token's `tid` (§6.2).
 */
export interface MonacaApi {
  getSession(): Promise<SessionInfo>;

  /** The tenant's own lifecycle record and the archive/reactivate pair. */
  getTenant(): Promise<Tenant>;
  updateTenant(body: UpdateTenantRequest): Promise<Tenant>;

  /** The account counter, today's activity and the reject-semantics quota. */
  getUsage(): Promise<Usage>;
  updateUsage(body: UpdateUsageRequest): Promise<Usage>;

  /**
   * Organizations are tenant-level: unlike the pages below they are not scoped to the org switcher,
   * because this is the page that defines the orgs the switcher offers.
   */
  listOrganizations(): Promise<Page<Organization>>;
  createOrganization(body: CreateOrganizationRequest): Promise<Organization>;
  updateOrganization(organizationId: string, body: UpdateOrganizationRequest): Promise<Organization>;

  /**
   * Applications are tenant-level for the same reason organizations are: one `client_id` namespace
   * serves the whole tenant, and an org switcher must never appear to scope who can sign in.
   */
  listClients(): Promise<Page<Client>>;
  createClient(body: CreateClientRequest): Promise<CreatedClient>;
  updateClient(clientId: string, body: UpdateClientRequest): Promise<Client>;
  rotateClientSecret(clientId: string): Promise<ClientSecret>;
  deleteClient(clientId: string): Promise<void>;

  /**
   * Groups belong to one organisation, so every call names its slug. The member list is account
   * ids: the group row carries no identity of its own beyond its name.
   */
  listGroups(org: string): Promise<Page<Group>>;
  createGroup(org: string, body: CreateGroupRequest): Promise<Group>;
  deleteGroup(org: string, groupId: string): Promise<void>;
  listGroupMembers(org: string, groupId: string): Promise<Page<string>>;
  addGroupMember(org: string, groupId: string, accountId: string): Promise<void>;
  removeGroupMember(org: string, groupId: string, accountId: string): Promise<void>;
  /** A group's bound role is an organisation role (`rol_…`), never a tenant role. */
  bindGroupRole(org: string, groupId: string, roleId: string): Promise<void>;
  unbindGroupRole(org: string, groupId: string, roleId: string): Promise<void>;
  /**
   * The allowlist that narrows an application (R3). An empty list is the way to remove the
   * restriction; `PUT` replaces the whole set, so the page edits a local copy and saves once.
   */
  listClientAccessRules(clientId: string): Promise<ClientAccessRuleList>;
  replaceClientAccessRules(
    clientId: string,
    rules: ClientAccessRuleInput[],
  ): Promise<ClientAccessRuleList>;

  /**
   * API resources are tenant-level: the identifier is an audience the whole tenant's applications
   * may request, and its scopes are published once for all of them.
   */
  listResources(): Promise<Page<ApiResource>>;
  createResource(body: CreateApiResourceRequest): Promise<ApiResource>;
  updateResource(resourceId: string, body: UpdateApiResourceRequest): Promise<ApiResource>;
  deleteResource(resourceId: string): Promise<void>;

  /**
   * External MCP servers (R3). The registry is what the data plane reads: the proxy path is
   * `/t/{tenant}/mcp/{name}`, and a server whose `upstream_auth` is `oauth` is connected per person.
   */
  listMcpServers(): Promise<Page<McpServer>>;
  createMcpServer(body: CreateMcpServerRequest): Promise<McpServer>;
  updateMcpServer(name: string, body: McpServerRequest): Promise<McpServer>;
  deleteMcpServer(name: string): Promise<void>;

  /** The tenant-wide account directory; organization membership is a separate concept. */
  listAccounts(query?: ListAccountsQuery): Promise<Page<AccountWithRoles>>;
  createAccount(body: CreateAccountRequest): Promise<AccountWithRoles>;
  /** The detail read, which also names the sign-in username for the edit form. */
  getAccount(accountId: string): Promise<AccountDetail>;
  updateAccount(accountId: string, body: UpdateAccountRequest): Promise<AccountDetail>;
  /** `confirm` absent asks for the dry-run counts; the real call repeats the account's email. */
  deleteAccount(accountId: string, confirm?: string): Promise<AccountDeletion>;

  /**
   * Tenant roles are what an account holds everywhere; organization roles are per-org and live
   * under `/orgs/{org}/roles`. A role is immutable once created, and deleting it also drops every
   * assignment.
   */
  listTenantRoles(): Promise<Page<TenantRole>>;
  createTenantRole(body: CreateTenantRoleRequest): Promise<TenantRole>;
  updateTenantRole(roleId: string, body: UpdateTenantRoleRequest): Promise<TenantRole>;
  deleteTenantRole(roleId: string): Promise<void>;
  assignAccountRole(accountId: string, roleId: string): Promise<void>;
  unassignAccountRole(accountId: string, roleId: string): Promise<void>;

  /**
   * The account's live sign-in sessions. Revoking one signs that browser out; revoking all of them
   * is the tenant-wide "sign out everywhere" lever, and both append to the audit chain.
   */
  listAccountSessions(accountId: string): Promise<Page<AccountSession>>;
  revokeAccountSession(accountId: string, sessionId: string): Promise<void>;
  revokeAccountSessions(accountId: string): Promise<RevokedSessions>;

  /**
   * The account's enrolled second factors. An administrator may read the metadata and reset the
   * authenticator, but never a secret; passkeys are removed one at a time.
   */
  getAccountSecurity(accountId: string): Promise<AccountSecurity>;
  resetAccountMfa(accountId: string): Promise<void>;
  deleteAccountPasskey(accountId: string, passkeyId: string): Promise<void>;

  /** Social sign-in providers, tenant-level; deleting one also drops every identity it linked. */
  listConnectors(): Promise<Page<Connector>>;
  createConnector(body: CreateConnectorRequest): Promise<Connector>;
  updateConnector(connectorId: string, body: UpdateConnectorRequest): Promise<Connector>;
  deleteConnector(connectorId: string): Promise<void>;

  /** The email/SMS delivery route; one row per channel, secret never returned. */
  getDeliveryConnector(channel: "email" | "sms"): Promise<DeliveryConnector>;
  updateDeliveryConnector(
    channel: "email" | "sms",
    body: UpdateDeliveryConnectorRequest,
  ): Promise<DeliveryConnector>;
  deleteDeliveryConnector(channel: "email" | "sms"): Promise<void>;

  /**
   * Enterprise SSO identity providers, tenant-level like social connectors. A connector owns the
   * email domains whose sign-ins it federates, and its client secret is never returned.
   */
  listSsoConnectors(): Promise<Page<SsoConnector>>;
  createSsoConnector(body: CreateSsoConnectorRequest): Promise<SsoConnector>;
  deleteSsoConnector(connectorId: string): Promise<void>;

  /**
   * The hosted sign-in switches — the one tenant-level screen that changes what every application's
   * sign-in page offers. The public page reads the same values without a token.
   */
  getSignInExperience(): Promise<SignInExperience>;
  updateSignInExperience(body: UpdateSignInExperienceRequest): Promise<SignInExperience>;

  /**
   * The request gates (§6.2): the four built-in endpoint defaults, every configured tenant or
   * client row, the per-IP layer and the live counters. A patch replaces the whole item list.
   */
  getRateLimits(): Promise<RateLimits>;
  updateRateLimits(body: UpdateRateLimitsRequest): Promise<RateLimits>;

  /**
   * The hosted page's language and custom copy. A phrase is addressed by the same dotted key the
   * page renders; an unknown key is stored but never shown. A patch replaces one language's whole
   * set, so omitted keys are deletions.
   */
  getSignInCopy(): Promise<SignInCopy>;
  updateSignInCopy(body: UpdateSignInCopyRequest): Promise<SignInCopy>;

  /**
   * The copy every outbox mail renders. A purpose without a tenant row answers the built-in
   * default with `customized: false`; resetting drops the row and restores that default.
   */
  listEmailTemplates(): Promise<Page<EmailTemplate>>;
  updateEmailTemplate(purpose: string, body: UpdateEmailTemplateRequest): Promise<EmailTemplate>;
  resetEmailTemplate(purpose: string): Promise<void>;

  /** Every purpose and locale with its effective copy; editing creates an override. */
  listMessageTemplates(channel?: "email" | "sms"): Promise<Page<MessageTemplate>>;
  updateMessageTemplate(
    purpose: string,
    locale: string,
    body: UpdateMessageTemplateRequest,
  ): Promise<MessageTemplate>;
  deleteMessageTemplate(purpose: string, locale: string): Promise<void>;
  restoreMessageTemplate(purpose: string, locale: string): Promise<MessageTemplate>;

  /**
   * Outbound webhook subscriptions, tenant-level like the sign-in switches: one endpoint may
   * receive the events of the whole tenant. The signing key is returned once on creation and
   * again on rotation — a list never echoes it.
   */
  listTenantDomains(): Promise<Page<TenantDomain>>;
  createTenantDomain(body: CreateTenantDomainRequest): Promise<TenantDomain>;
  tenantDomainAction(host: string, action: TenantDomainAction): Promise<TenantDomain>;
  deleteTenantDomain(host: string): Promise<void>;
  listHooks(): Promise<Page<Hook>>;
  createHook(body: CreateHookRequest): Promise<CreatedHook>;
  updateHook(hook: string, body: Partial<CreateHookRequest>): Promise<Hook>;
  deleteHook(hook: string): Promise<void>;

  listWorkloadTrust(): Promise<Page<WorkloadTrust>>;
  createWorkloadTrust(body: CreateWorkloadTrustRequest): Promise<WorkloadTrust>;
  deleteWorkloadTrust(id: string): Promise<void>;

  listCustomFields(): Promise<Page<CustomFieldDefinition>>;
  createCustomField(body: CreateCustomFieldRequest): Promise<CustomFieldDefinition>;
  deleteCustomField(key: string): Promise<void>;

  getSamlSpKey(): Promise<SamlSpKey | null>;
  putSamlSpKey(body: PutSamlSpKeyRequest): Promise<void>;

  listSamlConnectors(): Promise<Page<SamlConnector>>;
  createSamlConnector(body: CreateSamlConnectorRequest): Promise<SamlConnector>;
  deleteSamlConnector(connector: string): Promise<void>;

  listSigningKeys(): Promise<Page<SigningKey>>;
  rotateSigningKey(overlapSecs?: number): Promise<SigningKey>;
  retireSigningKey(kid: string): Promise<void>;

  listApiKeys(): Promise<Page<ApiKey>>;
  createApiKey(body: CreateApiKeyRequest): Promise<CreatedApiKey>;
  revokeApiKey(key: string): Promise<void>;

  listLdapConnectors(): Promise<Page<LdapConnector>>;
  createLdapConnector(body: CreateLdapConnectorRequest): Promise<LdapConnector>;
  updateLdapConnector(connector: string, body: Partial<CreateLdapConnectorRequest>): Promise<LdapConnector>;
  deleteLdapConnector(connector: string): Promise<void>;

  listWebhooks(): Promise<Page<Webhook>>;
  createWebhook(body: CreateWebhookRequest): Promise<CreatedWebhook>;
  updateWebhook(webhookId: string, body: UpdateWebhookRequest): Promise<Webhook>;
  rotateWebhookSecret(webhookId: string): Promise<WebhookSecret>;
  deleteWebhook(webhookId: string): Promise<void>;
  listWebhookDeliveries(webhookId: string): Promise<Page<WebhookDelivery>>;

  listMembers(org: string): Promise<Page<Member>>;
  addMember(org: string, body: AddMemberRequest): Promise<Member>;

  /**
   * The domains whose accounts join the org at sign-in, without an explicit membership.
   *
   * Organization-scoped like the member list: the same domain may not be registered to two orgs in
   * one tenant, and removing one stops future joins without touching existing members.
   */
  listOrgEmailDomains(org: string): Promise<Page<OrganizationEmailDomain>>;
  addOrgEmailDomain(org: string, body: AddOrgEmailDomainRequest): Promise<OrganizationEmailDomain>;
  removeOrgEmailDomain(org: string, domain: string): Promise<void>;

  /**
   * Pending invitations, which admit one address with one role at sign-in.
   *
   * Listing returns only live invitations: an accepted or expired one disappears from the page
   * without deleting the record that acceptance happened.
   */
  listOrgInvitations(org: string): Promise<Page<OrganizationInvitation>>;
  createOrgInvitation(org: string, body: CreateOrgInvitationRequest): Promise<OrganizationInvitation>;
  revokeOrgInvitation(org: string, invitationId: string): Promise<void>;

  /**
   * Org roles are scoped to the org in the path; the same member may hold different roles, and so
   * different scopes, in each organization. The membership rank is a separate concept.
   */
  listOrgRoles(org: string): Promise<Page<OrgRoleDetail>>;
  createOrgRole(org: string, body: CreateOrgRoleRequest): Promise<OrgRoleDetail>;
  updateOrgRole(org: string, roleId: string, body: UpdateOrgRoleRequest): Promise<OrgRoleDetail>;
  deleteOrgRole(org: string, roleId: string): Promise<void>;

  listMemberRoles(org: string, accountId: string): Promise<Page<OrgRoleDetail>>;
  assignMemberRole(org: string, accountId: string, body: AssignOrgRoleRequest): Promise<void>;
  unassignMemberRole(org: string, accountId: string, roleId: string): Promise<void>;

  listAgents(org: string): Promise<Page<Agent>>;
  createAgent(org: string, body: CreateAgentRequest): Promise<Agent>;
  /** Pause or resume a machine identity. There is no delete: keys, grants and audit outlive it. */
  updateAgent(org: string, agentId: string, state: "active" | "disabled"): Promise<Agent>;
  registerAgentKey(org: string, agentId: string, body: RegisterAgentKeyRequest): Promise<Agent>;
  revokeAgentKey(org: string, agentId: string, keyId: string): Promise<void>;

  listGrants(org: string): Promise<Page<Grant>>;
  createGrant(org: string, body: CreateGrantRequest): Promise<Grant>;
  revokeGrant(org: string, grantId: string): Promise<void>;

  listAudit(org: string, query?: ListAuditQuery): Promise<AuditPage>;
  listTenantAudit(query?: ListTenantAuditQuery): Promise<AuditPage>;
  /** What the delivery outbox is doing: counts, plus the messages it has given up on. */
  deliveryQueue(): Promise<DeliveryQueue>;
  verifyAudit(org: string, from?: number, to?: number): Promise<AuditIntegrity>;
  /** The chain as NDJSON, so the reader can re-verify it without trusting this console. */
  exportAudit(org: string, from?: number, to?: number): Promise<string>;
  exportTenantAudit(from?: number, to?: number): Promise<string>;
  /** The tenant-level chain, which belongs to no organization. */
  verifyTenantAudit(from?: number, to?: number): Promise<AuditIntegrity>;
}

/**
 * An error carrying the server's problem+json, so a page can show `title` and branch on
 * `monaca_error_code` without re-parsing a response.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  readonly problem: ProblemDetails | undefined;

  constructor(message: string, options: { status: number; problem?: ProblemDetails; code?: string }) {
    super(message);
    this.name = "ApiError";
    this.status = options.status;
    this.problem = options.problem;
    this.code = options.code ?? options.problem?.monaca_error_code;
  }

  /** A 401 means the BFF session is gone; the console should offer a sign-in, not a retry. */
  get isUnauthenticated(): boolean {
    return this.status === 401;
  }
}

/** Narrow an unknown throwable to something with a user-safe message. */
export function describeError(error: unknown): { title: string; detail?: string; code?: string } {
  if (error instanceof ApiError) {
    return { title: error.problem?.title ?? error.message, detail: error.problem?.detail, code: error.code };
  }
  if (error instanceof Error) return { title: error.message };
  return { title: String(error) };
}
