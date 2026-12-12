import { ref } from "vue";

import { zhCN } from "./i18n.zh-CN";

/**
 * Every user-visible string in the hosted sign-in page.
 *
 * Kept in one module so the page holds no literals and a locale layer can be added without touching
 * a template. The tone rules from the console apply here too, with one addition: this page is the
 * only place a stranger meets the product, so the copy explains what is happening rather than
 * assuming the reader knows what an "interaction" is.
 */
export const messages = {
  brand: {
    fallbackTenant: "monaca",
    poweredBy: "Monaca",
    terms: "Terms of service",
    privacy: "Privacy policy",
    website: "Website",
    support: "Contact support",
  },
  signIn: {
    title: "Sign in to continue",
    /** Shown above the form: who is asking, and for what. */
    request: "{client} wants to use your account",
    requestFallback: "An application wants to use your account",
    tenantLabel: "Tenant",
    organization: "Organization",
    scopes: "This will allow",
    expires: "This request expires",
    email: "Email",
    emailPlaceholder: "you@example.com",
    or: "or",
    continueWith: "Continue with {name}",
    ssoNote: "Your organization signs in with {name}. Continue there to finish signing in.",
    ssoContinue: "Continue with {name}",
    ssoRedirecting: "Taking you to {name}…",
    identifier: "Email or username",
    identifierPlaceholder: "you@example.com or your username",
    password: "Password",
    submit: "Sign in",
    submitting: "Signing in",
    cancel: "Cancel",
    cancelling: "Cancelling",
    showPassword: "Show password",
    hidePassword: "Hide password",
    /** The security note, kept short and factual rather than reassuring. */
    footnote: "Your password is sent only to this tenant's sign-in service.",
  },
  consent: {
    title: "Approve access",
    request: "{client} is asking to access your account",
    note: "You are signed in. Review what this application will be allowed to do.",
    remember: "Remember this decision",
    rememberHint:
      "When on, this application skips this screen next time it asks for the same scopes. Turn it off to approve just this request.",
    allow: "Allow access",
    allowSubmitting: "Approving",
    deny: "Deny",
    denySubmitting: "Denying",
  },
  /** The confirm-link prompt a social callback may park on. */
  link: {
    title: "Link this provider account?",
    note: "{provider} signed you in with {email}, which already belongs to an account here. Link this provider account and continue?",
    confirm: "Link and continue",
    confirming: "Linking",
    cancel: "Cancel",
    failed: "The link could not be completed. Try again.",
    expired: "This link request is no longer usable. Start the sign-in again.",
  },
  /** The way a visitor chooses between the four flows the page supports. */
  modes: {
    password: "Use a password",
    code: "Email me a sign-in code",
    signUp: "Create an account",
    reset: "Forgot your password?",
  },
  mfa: {
    title: "Two-step verification",
    note: "Open your authenticator app and enter the six-digit code it shows for {client}.",
    noteFallback: "Open your authenticator app and enter the six-digit code it shows.",
    code: "Six-digit code",
    codePlaceholder: "123456",
    verify: "Verify and continue",
    verifying: "Checking the code",
    useBackupCode: "Use a backup code instead",
    useTotp: "Use your authenticator app instead",
    backupCode: "Backup code",
    backupCodePlaceholder: "xxxxx-xxxxx",
    backupNote:
      "Enter one of the single-use codes you saved when you turned on two-step verification.",
    usePasskey: "Use a passkey instead",
    rememberDevice: "Trust this browser for 30 days",
  },
  /** The forced password change a paused sign-in demands (R2). */
  passwordChange: {
    title: "Choose a new password",
    note: "The password for {client} has expired or was reset. Pick a new one to continue.",
    noteFallback: "Your password has expired or was reset. Pick a new one to continue.",
    newPassword: "New password",
    confirm: "Repeat the new password",
    submit: "Save and continue",
    submitting: "Saving",
    mismatch: "The two passwords do not match",
    reused: "This password was used recently. Choose a different one.",
    required: "Enter a new password",
  },
  /** The mandatory-policy setup step: the account must enroll an authenticator before signing in. */
  mfaEnroll: {
    title: "Set up two-step verification",
    note: "Your organization requires a second factor. Add this account to an authenticator app, then enter the code it shows.",
    loading: "Preparing the setup",
    secret: "Setup key",
    secretHint:
      "Type this key into your authenticator app if scanning the link is not possible. It is shown only once.",
    open: "Open in an authenticator app",
    code: "Six-digit code",
    codePlaceholder: "123456",
    codeHint: "The app shows a new code every 30 seconds.",
    verify: "Verify and continue",
    verifying: "Checking the code",
    failed: "The setup could not be started. Reload the page to try again.",
  },
  /** Passkeys, the passwordless factor: a device-bound credential instead of a typed secret. */
  passkey: {
    signIn: "Sign in with a passkey",
    signingIn: "Waiting for your passkey",
    or: "or",
    mfaNote: "Confirm with the screen lock or security key you registered for this account.",
  },
  account: {
    title: "Account security",
    signedInAs: "Signed in as",
    mfaTitle: "Two-step verification",
    mfaOn: "An authenticator app is enrolled. Your password alone is no longer enough to sign in.",
    mfaOff: "No authenticator app is enrolled. A password is enough to sign in.",
    enable: "Set up an authenticator app",
    enabling: "Preparing the secret",
    disable: "Remove the authenticator app",
    disabling: "Removing",
    scan: "Add this secret to your authenticator app, then enter the six-digit code it shows. The setup expires in ten minutes.",
    secret: "Secret",
    code: "Six-digit code",
    verify: "Turn on two-step verification",
    verifying: "Checking the code",
    enabled: "Two-step verification is on.",
    disabled: "Two-step verification is off.",
    sessionRequired: "Sign in to manage your account security.",
    loadFailed: "Could not load your account.",
    refresh: "Start again",
    profileTitle: "Profile",
    displayNameLabel: "Display name",
    displayNamePlaceholder: "How your name appears to applications",
    usernameLabel: "Username",
    usernamePlaceholder: "e.g. alice",
    usernameHint: "3-32 letters, digits, `_` or `-`. You can sign in with this instead of your email.",
    avatarLabel: "Avatar URL",
    avatarPlaceholder: "https://cdn.example/you.png",
    avatarHint: "An absolute http(s) image URL. Applications receive it as the `picture` claim.",
    saveProfile: "Save profile",
    savingProfile: "Saving",
    profileSaved: "Your profile was updated.",
    usernameTaken: "That username is already taken. Choose another.",
    passwordTitle: "Password",
    currentPassword: "Current password",
    newPassword: "New password",
    passwordHint: "At least {min} characters.",
    passwordHintTypes:
      "At least {min} characters using {types} of: lowercase letters, uppercase letters, digits and symbols.",
    changePassword: "Change password",
    changingPassword: "Changing",
    passwordChanged: "Your password was changed. Other browsers were signed out.",
    noPassword: "This account signs in without a password.",
    sessionsTitle: "Signed-in devices",
    sessionsNote: "Browsers currently signed in to your account.",
    currentSession: "This browser",
    lastSeen: "Last active",
    sessionStarted: "Signed in",
    revoke: "Sign out",
    revoking: "Signing out",
    revokeOthers: "Sign out other browsers",
    revokingOthers: "Signing out others",
    otherSessionsRevoked: "Every other browser was signed out.",
    sessionRevoked: "That browser was signed out.",
    sessionsEmpty: "No signed-in devices.",
    appsTitle: "Authorized applications",
    appsNote:
      "Third-party applications you approved. Withdrawing an approval asks for consent the next time the application signs you in.",
    appsEmpty: "No application has been authorized.",
    appsGranted: "Approved {when}",
    appsRevoke: "Withdraw",
    appsRevoking: "Withdrawing",
    appsRevoked: "The application's access was withdrawn.",
    grantsTitle: "Agent grants",
    grantsNote:
      "Agents you let act for you. An agent can only use the scopes you hold yourself, and withdrawing a grant stops it renewing.",
    grantsEmpty: "You have not delegated anything to an agent.",
    grantsGranted: "Approved {when}",
    grantsWithdrawnAt: "withdrawn {when}",
    grantsExpired: "expired",
    grantsWithdraw: "Withdraw",
    grantsWithdrawing: "Withdrawing",
    grantsWithdrawn: "The grant was withdrawn.",
    grantsAgentLabel: "Agent",
    grantsScopesLabel: "Scopes",
    grantsScopesPlaceholder: "tools:read tools:write",
    grantsResourceLabel: "Resource",
    grantsSubsetNote:
      "A grant can only carry scopes your organization defines and you hold. The server refuses anything else and tells you which scope it was.",
    grantsApprove: "Approve grant",
    grantsApproving: "Approving",
    grantsApproved: "The grant was approved.",
    grantsRequired: "An agent id, at least one scope and a resource URL are required.",
    backupTitle: "Backup codes",
    backupNote: "Single-use codes for when you cannot reach your authenticator app.",
    backupRemaining: "{remaining} of 10 unused.",
    backupShownOnce: "Save these codes now. They are shown only once.",
    backupGenerate: "Generate backup codes",
    backupGenerating: "Generating",
    backupDisable: "Remove backup codes",
    backupDisabling: "Removing",
    backupGenerated: "Ten backup codes were generated. Store them somewhere safe.",
    backupRemoved: "Backup codes were removed.",
    passkeysTitle: "Passkeys",
    passkeysNote:
      "Sign in with this device's screen lock or a security key instead of a password. Up to 10.",
    passkeyEmpty: "No passkeys yet.",
    passkeyAdd: "Add a passkey",
    passkeyAdding: "Waiting for your device",
    passkeyNameLabel: "Name (optional)",
    passkeyNamePlaceholder: "e.g. This laptop",
    passkeyRename: "Rename",
    passkeyDelete: "Remove",
    passkeySaving: "Saving",
    passkeyRemoving: "Removing",
    passkeyCreated: "Your passkey was added.",
    passkeyRenamed: "The passkey was renamed.",
    passkeyDeleted: "The passkey was removed.",
    passkeyNoName: "Unnamed passkey",
    passkeyNeverUsed: "Never used",
    passkeyLastUsed: "Last used {when}",
    passkeyLimit: "You can add at most 10 passkeys.",
    emailTitle: "Email address",
    emailNote:
      "Sign-in and account mail go here. The change takes effect only after the code sent to the new address is confirmed.",
    emailLabel: "New email address",
    emailPlaceholder: "you@example.com",
    emailSend: "Send a confirmation code",
    emailSending: "Sending the code",
    emailCodeLabel: "Six-digit code",
    emailCodePlaceholder: "123456",
    emailCodeSent: "If the new address can receive mail, a code is on its way. It expires in ten minutes.",
    emailVerify: "Use this email address",
    emailVerifying: "Changing the address",
    emailChanged: "Your sign-in email was changed.",
    emailTaken: "Another account already uses that email address.",
    emailSame: "That is already this account's email address.",
    emailDifferent: "Use a different address",
    socialTitle: "Connected accounts",
    socialNote: "Sign in with a provider account instead of a password.",
    socialConnect: "Connect",
    socialDisconnect: "Disconnect",
    socialDisconnecting: "Disconnecting",
    socialLinked: "The provider account was connected.",
    socialUnlinked: "The provider account was disconnected.",
    socialTaken: "That provider account is already connected to another user.",
    socialFailed: "The provider account could not be connected. Try again.",
    rolesTitle: "Roles",
    rolesNote: "Roles an administrator assigned to this account.",
    rolesEmpty: "No roles are assigned.",
    trustedTitle: "Trusted browsers",
    trustedNote: "Browsers that skip the second factor for thirty days.",
    trustedEmpty: "No browser is trusted yet.",
    trustedCurrent: "This browser",
    trustedUnknown: "Unknown browser",
    trustedCreated: "Trusted {when}",
    trustedExpires: "Until {when}",
    trustedRevoke: "Forget",
    trustedRevoking: "Forgetting",
    trustedRevoked: "That browser will be asked for the second factor next time.",
    dangerTitle: "Delete this account",
    dangerNote:
      "This removes the account, its sessions, passkeys, connected providers and trusted browsers. It cannot be undone; we email a confirmation code first.",
    dangerRequest: "Email me a confirmation code",
    dangerRequesting: "Sending the code",
    dangerCodeLabel: "Six-digit code",
    dangerCodeSent: "A code is on its way. Enter it to finish deleting the account.",
    dangerConfirm: "Permanently delete this account",
    dangerConfirming: "Deleting the account",
    dangerDeleted: "Your account was deleted.",
    dangerDeletedNote: "The account and everything connected to it are gone. You can close this page.",
    dangerBackHome: "Go to sign in",
  },
  emailCode: {
    title: "Sign in with an email code",
    note: "We will email a six-digit code. It works once and expires in ten minutes.",
    send: "Email me a code",
    sending: "Sending the code",
    sent: "If that address can receive mail, a code is on its way.",
    code: "Six-digit code",
    codePlaceholder: "123456",
    verify: "Sign in",
    verifying: "Checking the code",
    changeEmail: "Use a different email",
    link: "Email me a sign-in link instead",
    linking: "Sending the link",
    linkSent: "A sign-in link is on its way. Open it from your inbox to continue.",
  },
  signUp: {
    title: "Create an account",
    note: "We will email a six-digit code to confirm the address before the account is created.",
    noteDirect: "This tenant creates the account right away; no email confirmation is required.",
    continue: "Continue",
    sending: "Sending the code",
    displayName: "Name",
    displayNamePlaceholder: "Your name",
    avatar: "Avatar URL (optional)",
    avatarPlaceholder: "https://example.com/avatar.png",
    avatarHint: "An absolute http(s) image URL. You can change it later.",
    username: "Username (optional)",
    usernamePlaceholder: "e.g. alice",
    usernameHint: "Use {min}-{max} letters, digits, `_` or `-`. You can sign in with it later.",
    password: "Password",
    passwordHint: "At least {min} characters.",
    passwordHintTypes:
      "At least {min} characters using {types} of: lowercase letters, uppercase letters, digits and symbols.",
    submit: "Create account",
    submitting: "Creating the account",
    changeEmail: "Use a different email",
  },
  reset: {
    title: "Reset your password",
    note: "We will email a six-digit code. Anyone signed in to this account is signed out after the reset.",
    send: "Email me a reset code",
    sending: "Sending the code",
    password: "New password",
    passwordHint: "At least {min} characters.",
    passwordHintTypes:
      "At least {min} characters using {types} of: lowercase letters, uppercase letters, digits and symbols.",
    submit: "Set a new password",
    submitting: "Setting the password",
    changeEmail: "Use a different email",
  },
  errors: {
    invalidCredentials: "That email or username and password combination is not recognised.",
    accountExists: "An account with that email already exists. Sign in instead.",
    identifierRequired: "Enter your email address or username.",
    usernameInvalid: "Use only letters, digits, `_` or `-` in the username, within the allowed length.",
    usernameTaken: "That username is already taken. Choose another.",
    weakPassword: "Use a password that meets the tenant's password policy.",
    invalidCode: "That code is not valid or has expired. Request a new one.",
    tooManyAttempts: "Too many attempts. Wait a moment, then request a new code.",
    captchaRequired: "Complete the security challenge below, then try again.",
    captchaFailed: "The security challenge was not accepted. Complete it again and retry.",
    accountLocked:
      "Too many failed sign-ins for this account. Wait a few minutes, then try again.",
    consentFailed: "Could not record your decision. Try again.",
    interactionNotFound: "This sign-in request no longer exists. Start again from the application.",
    interactionExpired: "This sign-in request has expired. Start again from the application.",
    interactionConsumed: "This sign-in request has already been used. Start again from the application.",
    invalidRequest: "The sign-in request is malformed.",
    network: "Could not reach the sign-in service. Check your connection and try again.",
    generic: "Sign-in failed.",
    emailRequired: "Enter your email address.",
    emailInvalid: "Enter a valid email address.",
    passwordRequired: "Enter your password.",
    codeRequired: "Enter the code from the email.",
    displayNameRequired: "Enter a name.",
    displayNameTooLong: "Use at most 80 characters.",
    avatarInvalid: "Enter an absolute http(s) image URL of at most 2048 characters, or leave it empty.",
    currentPasswordRequired: "Enter your current password.",
    newPasswordRequired: "Enter a new password.",
    currentPasswordInvalid: "That current password is not correct.",
    mfaCodeRequired: "Enter the six-digit code from your authenticator app.",
    backupCodeRequired: "Enter a ten-character backup code.",
    mfaInvalidCode: "That code is not valid. Check your authenticator app and try again.",
    mfaInvalidBackupCode: "That backup code is not valid or has already been used.",
    mfaTooManyAttempts: "Too many wrong codes. Start the sign-in again from the application.",
    passkeyUnsupported: "This browser cannot use passkeys.",
    passkeyFailed: "The passkey could not be verified. Try again, or use another method.",
    passkeyRejected: "That passkey was not accepted. Try again, or use another method.",
    passkeyNameRequired: "Enter a name for this passkey, or cancel.",
    missingInteraction: "This page needs a sign-in request id.",
    missingInteractionHint:
      "It is opened by an application as part of a sign-in flow, and cannot be used on its own.",
  },
  loading: {
    title: "Preparing sign-in",
    hint: "Checking the request with the sign-in service.",
  },
  done: {
    title: "Signed in",
    hint: "Redirecting you back to the application.",
  },
  cancelDone: {
    title: "Sign-in cancelled",
    hint: "Redirecting you back to the application.",
  },
} as const;

type Leaves<T, Prefix extends string = ""> = {
  [K in keyof T & string]: T[K] extends string ? `${Prefix}${K}` : Leaves<T[K], `${Prefix}${K}.`>;
}[keyof T & string];

export type MessageKey = Leaves<typeof messages>;

/**
 * The tenant's phrase overrides for the language this visit negotiated (§6.2 sign-in copy).
 *
 * A module-level ref because `t()` is called straight from templates: reading it inside `lookup`
 * makes every rendered string re-resolve when the copy arrives, without threading a store through
 * every component. Unknown keys are dropped, so the built-in dictionary decides what a page can say.
 */
const overrides = ref<Record<string, string>>({});

export function applyPhraseOverrides(language: string, phrases: Record<string, string>): void {
  const applied: Record<string, string> = {};
  for (const [key, value] of Object.entries(phrases)) {
    if (typeof value === "string" && lookupDefault(key) !== undefined) applied[key] = value;
  }
  overrides.value = applied;
  // The tenant's language wins for this visit; the visitor can still switch back to their own.
  if (language && browser.document) browser.document.documentElement.lang = language;
}

/** Forget the tenant's copy, for a page that navigates away or a test that starts over. */
export function clearPhraseOverrides(): void {
  overrides.value = {};
}

function walk(root: unknown, key: string): string | undefined {
  let node: unknown = root;
  for (const part of key.split(".")) {
    if (typeof node !== "object" || node === null) return undefined;
    node = (node as Record<string, unknown>)[part];
  }
  return typeof node === "string" ? node : undefined;
}

function lookupDefault(key: string): string | undefined {
  return walk(messages, key);
}

/**
 * The visit's locale, chosen by the browser and changeable by the visitor.
 *
 * A sign-in page is the one screen a stranger meets the product on; showing it in a language they
 * were not reading anything else in is a poor first impression. The tenant's phrase overrides still
 * win over this — an operator who wrote their own wording meant it for every locale.
 */
export const locales = ["en", "zh-CN"] as const;
export type Locale = (typeof locales)[number];

const STORAGE_KEY = "monaca.auth.locale";

const browser = globalThis as {
  localStorage?: { getItem(key: string): string | null; setItem(key: string, value: string): void };
  navigator?: { language?: string };
  document?: { documentElement: { lang: string } };
};

function detectLocale(): Locale {
  try {
    const stored = browser.localStorage?.getItem(STORAGE_KEY);
    if (stored === "en" || stored === "zh-CN") return stored;
  } catch {
    // No storage: fall through to the browser's language.
  }
  return (browser.navigator?.language ?? "en").toLowerCase().startsWith("zh") ? "zh-CN" : "en";
}

export const locale = ref<Locale>(detectLocale());

export function setLocale(next: Locale): void {
  locale.value = next;
  try {
    browser.localStorage?.setItem(STORAGE_KEY, next);
  } catch {
    // Applies to this visit only.
  }
  if (browser.document) browser.document.documentElement.lang = next;
}

if (browser.document) browser.document.documentElement.lang = locale.value;

const dictionaries: Record<Locale, unknown> = { en: messages, "zh-CN": zhCN };

function lookup(key: string): string | undefined {
  // Precedence: the tenant's copy, then the visitor's locale, then English.
  return overrides.value[key] ?? walk(dictionaries[locale.value], key) ?? walk(messages, key);
}

export function t(key: MessageKey, params?: Record<string, string | number>): string {
  const template = lookup(key) ?? key;
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => {
    const value = params[name];
    return value === undefined ? match : String(value);
  });
}
