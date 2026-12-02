create table if not exists public.user_profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  garmin_email_enc text,
  garmin_pass_enc text,
  garmin_tokens_enc text,
  gemini_key_enc text,
  updated_at timestamptz default now()
);

create table if not exists public.workout_history (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  date date default current_date,
  metrics jsonb,
  workout_md text,
  feedback text check (feedback in ('Fácil', 'Normal', 'Duro')),
  created_at timestamptz default now()
);

create index if not exists workout_history_user_created_idx
  on public.workout_history (user_id, created_at desc);

alter table public.user_profiles enable row level security;
alter table public.workout_history enable row level security;

drop policy if exists "profiles_select_own" on public.user_profiles;
create policy "profiles_select_own" on public.user_profiles
  for select to authenticated
  using (auth.uid() = user_id);

drop policy if exists "history_select_own" on public.workout_history;
create policy "history_select_own" on public.workout_history
  for select to authenticated
  using (auth.uid() = user_id);

revoke all on public.user_profiles from anon, authenticated;
grant select (user_id, updated_at) on public.user_profiles to authenticated;

revoke all on public.workout_history from anon, authenticated;
grant select on public.workout_history to authenticated;
