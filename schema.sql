create table if not exists public.user_profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  garmin_api_key_enc text,
  gemini_key_enc text,
  preferences jsonb default '{}'::jsonb,
  updated_at timestamptz default now()
);

create table if not exists public.workout_history (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  date date default current_date,
  metrics jsonb,
  workout_md text,
  feedback text,
  created_at timestamptz default now()
);

create table if not exists public.daily_metrics (
  user_id uuid not null references auth.users (id) on delete cascade,
  date date not null,
  sleep_hours numeric,
  sleep_score numeric,
  resting_hr numeric,
  hrv numeric,
  hrv_status text,
  body_battery numeric,
  activities jsonb not null default '[]'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (user_id, date)
);

alter table public.user_profiles add column if not exists garmin_api_key_enc text;
alter table public.user_profiles add column if not exists preferences jsonb default '{}'::jsonb;

create index if not exists workout_history_user_created_idx on public.workout_history (user_id, created_at desc);
create index if not exists daily_metrics_user_date_idx on public.daily_metrics (user_id, date desc);

alter table public.user_profiles enable row level security;
alter table public.workout_history enable row level security;
alter table public.daily_metrics enable row level security;

drop policy if exists "profiles_select_own" on public.user_profiles;
create policy "profiles_select_own" on public.user_profiles for select to authenticated using (auth.uid() = user_id);
drop policy if exists "history_select_own" on public.workout_history;
create policy "history_select_own" on public.workout_history for select to authenticated using (auth.uid() = user_id);
drop policy if exists "daily_metrics_select_own" on public.daily_metrics;
create policy "daily_metrics_select_own" on public.daily_metrics for select to authenticated using (auth.uid() = user_id);

revoke all on public.user_profiles from anon, authenticated;
grant select (user_id, updated_at) on public.user_profiles to authenticated;
revoke all on public.workout_history from anon, authenticated;
grant select on public.workout_history to authenticated;
revoke all on public.daily_metrics from anon, authenticated;
grant select on public.daily_metrics to authenticated;

alter table public.user_profiles add column if not exists garmin_token_enc text;
alter table public.user_profiles add column if not exists garmin_token_expires_at timestamptz;

create table if not exists public.training_plans (
  user_id uuid primary key references auth.users(id) on delete cascade,
  title text,
  plan jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
alter table public.training_plans enable row level security;
drop policy if exists "plans_select_own" on public.training_plans;
create policy "plans_select_own" on public.training_plans for select to authenticated using (auth.uid() = user_id);
revoke all on public.training_plans from anon, authenticated;
grant select on public.training_plans to authenticated;
grant all on all tables in schema public to service_role;
grant all on all sequences in schema public to service_role;

create table if not exists public.session_logs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  week_idx int not null,
  day_idx int not null,
  status text not null default 'completed',
  planned jsonb not null default '{}'::jsonb,
  actual jsonb not null default '{}'::jsonb,
  activity_id text,
  completed_at timestamptz not null default now(),
  unique (user_id, week_idx, day_idx)
);
create index if not exists session_logs_user_idx on public.session_logs(user_id, completed_at desc);
alter table public.session_logs enable row level security;
drop policy if exists "session_logs_select_own" on public.session_logs;
create policy "session_logs_select_own" on public.session_logs for select to authenticated using (auth.uid() = user_id);
revoke all on public.session_logs from anon, authenticated;
grant select on public.session_logs to authenticated;
grant all on all tables in schema public to service_role;
grant all on all sequences in schema public to service_role;

create table if not exists public.activities (
  user_id uuid not null references auth.users(id) on delete cascade,
  activity_id text not null,
  start_time text,
  name text,
  type text,
  summary jsonb not null default '{}'::jsonb,
  laps jsonb,
  zones jsonb,
  samples jsonb,
  updated_at timestamptz not null default now(),
  primary key (user_id, activity_id)
);
create index if not exists activities_user_start_idx on public.activities(user_id, start_time desc);
alter table public.activities enable row level security;
drop policy if exists "activities_select_own" on public.activities;
create policy "activities_select_own" on public.activities for select to authenticated using (auth.uid() = user_id);
revoke all on public.activities from anon, authenticated;
grant select on public.activities to authenticated;
alter table public.session_logs add column if not exists live jsonb;
grant all on all tables in schema public to service_role;
grant all on all sequences in schema public to service_role;

alter table public.user_profiles add column if not exists intervals_athlete_id text;
alter table public.user_profiles add column if not exists intervals_key_enc text;

create table if not exists public.coach_knowledge_backup (
  id text primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
create index if not exists coach_knowledge_backup_user_idx on public.coach_knowledge_backup(user_id);
alter table public.coach_knowledge_backup enable row level security;
drop policy if exists "knowledge_backup_select_own" on public.coach_knowledge_backup;
create policy "knowledge_backup_select_own" on public.coach_knowledge_backup for select to authenticated using (auth.uid() = user_id);
revoke all on public.coach_knowledge_backup from anon, authenticated;
grant select on public.coach_knowledge_backup to authenticated;

create index if not exists training_plans_user_idx on public.training_plans(user_id);
create index if not exists workout_history_user_date_idx on public.workout_history(user_id, date desc);
create index if not exists session_logs_user_week_day_idx on public.session_logs(user_id, week_idx, day_idx);

do $$
declare t text;
begin
  foreach t in array array['user_profiles','workout_history','daily_metrics','training_plans','session_logs','activities','coach_knowledge_backup']
  loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon', t);
    execute format('revoke insert, update, delete, truncate, references, trigger on public.%I from authenticated', t);
    execute format('grant all on public.%I to service_role', t);
  end loop;
end $$;
