-- Teaching Project — Supabase schema
-- Run once in Supabase Dashboard > SQL Editor (project region: Mumbai ap-south-1)
-- Safe to re-run: uses IF NOT EXISTS / DROP POLICY IF EXISTS where practical.

create extension if not exists pgcrypto;

-- ============ TABLES ============
create table if not exists public.members (
  id uuid primary key,                       -- = auth.users.id once signed up; for allowlist pre-invite use gen_random_uuid()
  email text not null unique,
  name text not null default '',
  role text not null check (role in ('admin','student')) default 'student',
  batch text not null default '',
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.student_repos (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.members(id) on delete cascade,
  repo_full_name text not null,              -- e.g. username/practicals
  is_primary boolean not null default true,
  created_at timestamptz not null default now(),
  unique (student_id, repo_full_name)
);

create table if not exists public.lessons (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  github_path text not null,                 -- path in theeasylearn/frontend55, e.g. web-development/html/1_demo.html
  topic text not null default '',
  lesson_date date not null default current_date,
  published boolean not null default true,
  created_by uuid references public.members(id),
  created_at timestamptz not null default now()
);

create table if not exists public.practicals (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text not null default '',
  lesson_id uuid references public.lessons(id) on delete set null,
  due_date date,
  max_marks numeric not null default 10,
  published boolean not null default true,
  created_by uuid references public.members(id),
  created_at timestamptz not null default now()
);

create table if not exists public.submissions (
  id uuid primary key default gen_random_uuid(),
  practical_id uuid not null references public.practicals(id) on delete cascade,
  student_id uuid not null references public.members(id) on delete cascade,
  repo_full_name text not null,
  file_path text not null default '',
  commit_sha text not null default '',
  note text not null default '',
  status text not null check (status in ('submitted','reviewed','changes_requested')) default 'submitted',
  submitted_at timestamptz not null default now(),
  unique (practical_id, student_id)
);

create table if not exists public.reviews (
  id uuid primary key default gen_random_uuid(),
  submission_id uuid not null unique references public.submissions(id) on delete cascade,
  reviewer_id uuid references public.members(id),
  marks numeric not null,
  remarks text not null default '',
  status text not null check (status in ('graded','changes_requested')) default 'graded',
  reviewed_at timestamptz not null default now()
);

create index if not exists idx_submissions_student on public.submissions(student_id);
create index if not exists idx_submissions_practical on public.submissions(practical_id);
create index if not exists idx_members_email on public.members(lower(email));

-- ============ HELPERS ============
-- Current user's member row id (matched by auth uid OR verified email for pre-invited rows)
create or replace function public.my_member_id() returns uuid
language sql stable security definer set search_path = public as $$
  select id from public.members
  where active and (id = auth.uid() or lower(email) = lower(coalesce(auth.jwt()->>'email','')))
  limit 1
$$;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.members
    where active and role = 'admin'
      and (id = auth.uid() or lower(email) = lower(coalesce(auth.jwt()->>'email','')))
  )
$$;

create or replace function public.is_member() returns boolean
language sql stable security definer set search_path = public as $$
  select public.my_member_id() is not null
$$;

-- On signup, link pre-invited member row to the new auth user id is NOT done by
-- rewriting PK (FKs). Instead my_member_id()/is_admin() match by verified email,
-- so allowlisted students work immediately after signup with the same email.

-- ============ RLS ============
alter table public.members enable row level security;
alter table public.student_repos enable row level security;
alter table public.lessons enable row level security;
alter table public.practicals enable row level security;
alter table public.submissions enable row level security;
alter table public.reviews enable row level security;

-- members: admin all; student reads own row
drop policy if exists members_admin_all on public.members;
create policy members_admin_all on public.members for all to authenticated
  using (public.is_admin()) with check (public.is_admin());
drop policy if exists members_self_read on public.members;
create policy members_self_read on public.members for select to authenticated
  using (id = public.my_member_id());

-- student_repos: admin all; student own CRUD
drop policy if exists repos_admin_all on public.student_repos;
create policy repos_admin_all on public.student_repos for all to authenticated
  using (public.is_admin()) with check (public.is_admin());
drop policy if exists repos_self_all on public.student_repos;
create policy repos_self_all on public.student_repos for all to authenticated
  using (student_id = public.my_member_id())
  with check (student_id = public.my_member_id());

-- lessons: admin all; members read published
drop policy if exists lessons_admin_all on public.lessons;
create policy lessons_admin_all on public.lessons for all to authenticated
  using (public.is_admin()) with check (public.is_admin());
drop policy if exists lessons_member_read on public.lessons;
create policy lessons_member_read on public.lessons for select to authenticated
  using (published and public.is_member());

-- practicals: admin all; members read published
drop policy if exists practicals_admin_all on public.practicals;
create policy practicals_admin_all on public.practicals for all to authenticated
  using (public.is_admin()) with check (public.is_admin());
drop policy if exists practicals_member_read on public.practicals;
create policy practicals_member_read on public.practicals for select to authenticated
  using (published and public.is_member());

-- submissions: admin all; student own read/insert/update (resubmit)
drop policy if exists submissions_admin_all on public.submissions;
create policy submissions_admin_all on public.submissions for all to authenticated
  using (public.is_admin()) with check (public.is_admin());
drop policy if exists submissions_self_read on public.submissions;
create policy submissions_self_read on public.submissions for select to authenticated
  using (student_id = public.my_member_id());
drop policy if exists submissions_self_insert on public.submissions;
create policy submissions_self_insert on public.submissions for insert to authenticated
  with check (student_id = public.my_member_id());
drop policy if exists submissions_self_update on public.submissions;
create policy submissions_self_update on public.submissions for update to authenticated
  using (student_id = public.my_member_id())
  with check (student_id = public.my_member_id() and status = 'submitted');

-- reviews: admin all; student reads reviews of own submissions. Students never write marks.
drop policy if exists reviews_admin_all on public.reviews;
create policy reviews_admin_all on public.reviews for all to authenticated
  using (public.is_admin()) with check (public.is_admin());
drop policy if exists reviews_self_read on public.reviews;
create policy reviews_self_read on public.reviews for select to authenticated
  using (exists (
    select 1 from public.submissions s
    where s.id = reviews.submission_id and s.student_id = public.my_member_id()
  ));

-- ============ FIRST ADMIN (run manually after creating admin auth user) ============
-- insert into public.members (id, email, name, role)
-- values (gen_random_uuid(), 'YOUR_ADMIN_EMAIL', 'Jeel', 'admin')
-- on conflict (email) do update set role = 'admin', active = true;
