-- Reports are isolated by Supabase Auth user. Apply once to your own project.
create table public.audits (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  report jsonb not null check (jsonb_typeof(report) = 'object')
);
alter table public.audits enable row level security;
revoke all on public.audits from anon, authenticated;
grant select, insert on public.audits to authenticated;
create policy "Users read their own audits" on public.audits for select to authenticated
  using ((select auth.uid()) = user_id);
create policy "Users insert their own audits" on public.audits for insert to authenticated
  with check ((select auth.uid()) = user_id);
create index audits_user_created_idx on public.audits (user_id, created_at desc);
