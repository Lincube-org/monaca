-- China social providers — Batch P (R2-03).
--
-- tenant_45 constrained `provider` to the three built-in OAuth/OIDC mappings. The China
-- providers are implemented by this server too (each has its own token and userinfo shape),
-- so they belong in the same column rather than in the free-form `generic` path.

ALTER TABLE tenant.social_connectors
  DROP CONSTRAINT IF EXISTS social_connectors_provider_check;

ALTER TABLE tenant.social_connectors
  ADD CONSTRAINT social_connectors_provider_check
  CHECK (provider IN (
    'generic',
    'github',
    'google',
    'wechat_qr',
    'wechat_mp',
    'feishu',
    'wecom',
    'dingtalk'
  ));
