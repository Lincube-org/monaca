-- China delivery providers — Batch P (R9-01).
--
-- tenant_50 constrained each channel to its two original transports. The China clouds need a
-- signed request shape rather than the generic JSON POST, so each becomes its own provider row.
-- A provider is bound to the channel it can actually deliver on.

ALTER TABLE tenant.delivery_connector
  DROP CONSTRAINT IF EXISTS delivery_connector_provider_check;

ALTER TABLE tenant.delivery_connector
  ADD CONSTRAINT delivery_connector_provider_check
  CHECK ((channel = 'email' AND provider IN ('http','smtp','aliyun_dm','tencent_ses'))
      OR (channel = 'sms'   AND provider IN ('http','twilio','aliyun_sms','tencent_sms')));
