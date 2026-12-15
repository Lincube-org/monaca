-- Org roles may publish only directory and revocation rows that belong to their own org.
-- The SECURITY DEFINER functions derive the org from the SET LOCAL ROLE selected by begin_org.
CREATE OR REPLACE FUNCTION tenant.register_org_agent(p_agent_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, tenant
AS $$
DECLARE
  caller_role text := current_setting('role', true);
  caller_org uuid;
  caller_schema text;
  agent_exists boolean;
BEGIN
  SELECT id, schema_name INTO caller_org, caller_schema
    FROM tenant.organizations
   WHERE role_name = caller_role;
  IF caller_org IS NULL THEN
    RAISE EXCEPTION 'organization role is required' USING ERRCODE = '42501';
  END IF;

  EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.agents WHERE id = $1)', caller_schema)
     INTO agent_exists USING p_agent_id;
  IF NOT agent_exists THEN
    RAISE EXCEPTION 'agent is outside the current organization' USING ERRCODE = '42501';
  END IF;

  INSERT INTO tenant.agent_directory (agent_id, org_id)
  VALUES (p_agent_id, caller_org)
  ON CONFLICT (agent_id) DO NOTHING;
END;
$$;

CREATE OR REPLACE FUNCTION tenant.publish_org_revocation(p_kind text, p_target uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, tenant
AS $$
DECLARE
  caller_role text := current_setting('role', true);
  caller_schema text;
  target_exists boolean;
BEGIN
  SELECT schema_name INTO caller_schema
    FROM tenant.organizations
   WHERE role_name = caller_role;
  IF caller_schema IS NULL THEN
    RAISE EXCEPTION 'organization role is required' USING ERRCODE = '42501';
  END IF;

  IF p_kind = 'grant' THEN
    EXECUTE format(
      'SELECT EXISTS (SELECT 1 FROM %I.grants WHERE id = $1 AND revoked_at IS NOT NULL)',
      caller_schema
    ) INTO target_exists USING p_target;
  ELSIF p_kind = 'agent' THEN
    EXECUTE format(
      'SELECT EXISTS (SELECT 1 FROM %I.agents WHERE id = $1 AND state = ''disabled'')',
      caller_schema
    ) INTO target_exists USING p_target;
  ELSE
    RAISE EXCEPTION 'unsupported organization revocation kind' USING ERRCODE = '42501';
  END IF;

  IF NOT target_exists THEN
    RAISE EXCEPTION 'revocation target is outside the current organization' USING ERRCODE = '42501';
  END IF;

  INSERT INTO tenant.revocation_log (kind, target, expires_at)
  VALUES (p_kind, p_target, now() + interval '300 seconds');
END;
$$;

REVOKE ALL ON FUNCTION tenant.register_org_agent(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION tenant.publish_org_revocation(text, uuid) FROM PUBLIC;
