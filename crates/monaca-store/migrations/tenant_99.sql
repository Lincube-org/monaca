-- SMS uses the tenant rate-limit table for its billable daily sending budget.
ALTER TABLE tenant.rate_limits
  DROP CONSTRAINT IF EXISTS rate_limits_endpoint_check;

ALTER TABLE tenant.rate_limits
  ADD CONSTRAINT rate_limits_endpoint_check
  CHECK (endpoint IN ('authorize', 'token', 'userinfo', 'management', 'sms'));
