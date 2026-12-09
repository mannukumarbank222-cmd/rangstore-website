-- RangStore schema
create table if not exists public.admins (user_id uuid primary key references auth.users(id) on delete cascade);

create table if not exists public.apps (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null default auth.uid() references auth.users(id) on delete cascade,
  name text not null,
  package_name text not null,
  developer_name text not null,
  category text not null default 'Tools',
  short_desc text not null default '',
  description text not null default '',
  version text not null default '1.0',
  icon_url text,
  apk_url text not null,
  apk_size_mb numeric,
  screenshots text[] not null default '{}',
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  reject_reason text,
  downloads bigint not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path=public as
$$ select exists(select 1 from public.admins where user_id = auth.uid()) $$;

alter table public.apps enable row level security;
alter table public.admins enable row level security;

drop policy if exists "public read approved" on public.apps;
create policy "public read approved" on public.apps for select using (status='approved' or owner=auth.uid() or public.is_admin());
drop policy if exists "dev insert own pending" on public.apps;
create policy "dev insert own pending" on public.apps for insert to authenticated with check (owner=auth.uid() and status='pending');
drop policy if exists "dev update own -> pending" on public.apps;
create policy "dev update own -> pending" on public.apps for update to authenticated using (owner=auth.uid()) with check (owner=auth.uid() and status='pending');
drop policy if exists "admin update" on public.apps;
create policy "admin update" on public.apps for update to authenticated using (public.is_admin()) with check (true);
drop policy if exists "owner or admin delete" on public.apps;
create policy "owner or admin delete" on public.apps for delete to authenticated using (owner=auth.uid() or public.is_admin());
drop policy if exists "admins read self" on public.admins;
create policy "admins read self" on public.admins for select to authenticated using (user_id=auth.uid());

create or replace function public.count_download(app uuid) returns void
language sql security definer set search_path=public as
$$ update public.apps set downloads = downloads + 1 where id = app and status='approved' $$;
grant execute on function public.count_download(uuid) to anon, authenticated;

-- Storage buckets (public read, auth upload into own folder)
insert into storage.buckets (id, name, public, file_size_limit) values
 ('apks','apks', true, 52428800), ('images','images', true, 5242880)
on conflict (id) do nothing;

drop policy if exists "auth upload own folder" on storage.objects;
create policy "auth upload own folder" on storage.objects for insert to authenticated
 with check (bucket_id in ('apks','images') and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists "owner delete own files" on storage.objects;
create policy "owner delete own files" on storage.objects for delete to authenticated
 using (bucket_id in ('apks','images') and (storage.foldername(name))[1] = auth.uid()::text);
