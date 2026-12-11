-- Run in the project's SQL Editor after synchronizing at least one audit.
-- All changes are inside a transaction and are rolled back.
begin;

do $$
declare
  owner_id uuid;
  audit_id bigint;
  other_id uuid;
begin
  select id, user_id into audit_id, owner_id from public.audits order by id limit 1;
  if audit_id is null then
    raise exception 'No audits found. Synchronize an audit before running this check.';
  end if;
  other_id := case when owner_id = '00000000-0000-0000-0000-000000000001'::uuid
    then '00000000-0000-0000-0000-000000000002'::uuid
    else '00000000-0000-0000-0000-000000000001'::uuid end;
  perform set_config('cybermirror.test_audit', audit_id::text, true);
  perform set_config('cybermirror.test_owner', owner_id::text, true);
  perform set_config('cybermirror.test_other', other_id::text, true);
end $$;

set local role authenticated;
do $$
begin
  perform set_config('request.jwt.claim.sub', current_setting('cybermirror.test_owner'), true);
  perform set_config('request.jwt.claims', json_build_object('sub', current_setting('cybermirror.test_owner'))::text, true);
  if not exists (select 1 from public.audits where id = current_setting('cybermirror.test_audit')::bigint) then
    raise exception 'The owner cannot read the audit.';
  end if;
  perform set_config('request.jwt.claim.sub', current_setting('cybermirror.test_other'), true);
  perform set_config('request.jwt.claims', json_build_object('sub', current_setting('cybermirror.test_other'))::text, true);
  if exists (select 1 from public.audits where id = current_setting('cybermirror.test_audit')::bigint) then
    raise exception 'RLS failure: another user can read the audit.';
  end if;
  begin
    insert into public.audits (user_id, report)
      values (current_setting('cybermirror.test_owner')::uuid, '{"test":true}');
    raise exception 'RLS failure: another user can insert for the owner.';
  exception when insufficient_privilege then
    null; -- Expected RLS rejection.
  end;
end $$;

reset role;
set local role anon;
do $$
begin
  begin
    perform 1 from public.audits limit 1;
    raise exception 'Permission failure: anonymous users can read audits.';
  exception when insufficient_privilege then
    null; -- Expected permission rejection.
  end;
end $$;

reset role;
rollback;
