-- Keep capability replay claims inside fixed SECURITY DEFINER operations. The gateway role can
-- neither read nor mutate the replay table directly, and these functions retain a small clock
-- skew window for hosts synchronized by NTP.
DROP POLICY IF EXISTS module_capability_claim ON public.gateway_module_capabilities;
CREATE POLICY module_capability_claim ON public.gateway_module_capabilities
  FOR INSERT WITH CHECK (
    expires_at > now() - interval '5 seconds'
    AND expires_at <= now() + interval '45 seconds'
  );
DROP POLICY IF EXISTS module_capability_expire ON public.gateway_module_capabilities;
CREATE POLICY module_capability_expire ON public.gateway_module_capabilities
  FOR DELETE USING (expires_at <= now() - interval '5 seconds');

CREATE OR REPLACE FUNCTION public.claim_module_capability(
  p_module_name text,
  p_nonce_hash text,
  p_expires_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
BEGIN
  IF p_module_name !~ '^[a-z][a-z0-9-]{0,39}$'
     OR p_nonce_hash !~ '^[0-9a-f]{64}$'
     OR p_expires_at <= pg_catalog.now() - interval '5 seconds'
     OR p_expires_at > pg_catalog.now() + interval '45 seconds' THEN
    RETURN false;
  END IF;

  INSERT INTO public.gateway_module_capabilities (module_name, nonce_hash, expires_at)
  VALUES (p_module_name, p_nonce_hash, p_expires_at)
  ON CONFLICT (module_name, nonce_hash) DO NOTHING;
  RETURN FOUND;
END
$function$;

CREATE OR REPLACE FUNCTION public.expire_module_capabilities()
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
DECLARE
  removed bigint;
BEGIN
  DELETE FROM public.gateway_module_capabilities
  WHERE expires_at <= pg_catalog.now() - interval '5 seconds';
  GET DIAGNOSTICS removed = ROW_COUNT;
  RETURN removed;
END
$function$;

REVOKE ALL ON FUNCTION public.claim_module_capability(text, text, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.expire_module_capabilities() FROM PUBLIC;
