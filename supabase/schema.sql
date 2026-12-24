-- Greywinter Gamez City Builder account + save schema
-- Run this in Supabase SQL Editor. Uses bcrypt PIN hashes and short-lived random sessions.
create extension if not exists pgcrypto;

create table if not exists public.city_accounts (
  id uuid primary key default gen_random_uuid(),
  username text not null unique check (username ~ '^[a-z]{1,8}$'),
  pin_hash text not null,
  failed_attempts integer not null default 0,
  locked_until timestamptz,
  city_state jsonb not null default '{"level":1,"money":1000,"population":2,"buildings":[],"trees":[],"taxRate":0}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.city_sessions (
  token_hash text primary key,
  account_id uuid not null references public.city_accounts(id) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

alter table public.city_accounts enable row level security;
alter table public.city_sessions enable row level security;
revoke all on public.city_accounts from anon, authenticated;
revoke all on public.city_sessions from anon, authenticated;

create or replace function public.city_new_session(p_account_id uuid)
returns text
language plpgsql security definer set search_path = public, extensions
as $$
declare v_token text;
begin
  v_token := encode(gen_random_bytes(32), 'hex');
  insert into public.city_sessions(token_hash, account_id, expires_at)
  values (encode(digest(v_token, 'sha256'), 'hex'), p_account_id, now() + interval '30 days');
  return v_token;
end;
$$;

create or replace function public.city_register(p_username text, p_pin text)
returns text
language plpgsql security definer set search_path = public, extensions
as $$
declare v_id uuid;
begin
  if p_username !~ '^[a-z]{1,8}$' or p_pin !~ '^[0-9]{4}$' then
    raise exception 'Username must be 1-8 lowercase letters and PIN must be 4 digits.';
  end if;
  if lower(p_username) = any(array['admin','administrator','support','greywinter','system','moderator','owner','null','undefined']) then
    raise exception 'That username is unavailable.';
  end if;
  insert into public.city_accounts(username, pin_hash)
  values (p_username, crypt(p_pin, gen_salt('bf', 12)))
  returning id into v_id;
  return public.city_new_session(v_id);
exception when unique_violation then
  raise exception 'That username is already taken.';
end;
$$;

create or replace function public.city_login(p_username text, p_pin text)
returns text
language plpgsql security definer set search_path = public, extensions
as $$
declare a public.city_accounts%rowtype;
begin
  if p_username !~ '^[a-z]{1,8}$' or p_pin !~ '^[0-9]{4}$' then
    raise exception 'Check your username and 4-digit PIN.';
  end if;
  select * into a from public.city_accounts where username = p_username for update;
  if not found then raise exception 'Username or PIN is incorrect.'; end if;
  if a.locked_until is not null and a.locked_until > now() then
    raise exception 'Too many attempts. Try again later.';
  end if;
  if a.pin_hash <> crypt(p_pin, a.pin_hash) then
    update public.city_accounts
      set failed_attempts = failed_attempts + 1,
          locked_until = case when failed_attempts + 1 >= 8 then now() + interval '15 minutes' else locked_until end
      where id = a.id;
    raise exception 'Username or PIN is incorrect.';
  end if;
  update public.city_accounts set failed_attempts = 0, locked_until = null where id = a.id;
  return public.city_new_session(a.id);
end;
$$;

create or replace function public.city_load(p_token text)
returns jsonb
language plpgsql security definer set search_path = public, extensions
as $$
declare v_state jsonb;
begin
  select a.city_state into v_state
  from public.city_sessions s join public.city_accounts a on a.id = s.account_id
  where s.token_hash = encode(digest(p_token, 'sha256'), 'hex') and s.expires_at > now();
  if v_state is null then raise exception 'Session expired. Please sign in again.'; end if;
  return v_state;
end;
$$;

create or replace function public.city_save(p_token text, p_state jsonb)
returns boolean
language plpgsql security definer set search_path = public, extensions
as $$
declare v_id uuid;
begin
  if p_state is null or jsonb_typeof(p_state) <> 'object'
     or coalesce((p_state->>'level')::integer, 0) not between 1 and 100
     or coalesce((p_state->>'money')::numeric, -1) < 0 then
    raise exception 'Invalid city save data.';
  end if;
  select account_id into v_id from public.city_sessions
  where token_hash = encode(digest(p_token, 'sha256'), 'hex') and expires_at > now();
  if v_id is null then raise exception 'Session expired. Please sign in again.'; end if;
  update public.city_accounts set city_state = p_state, updated_at = now() where id = v_id;
  return true;
end;
$$;

revoke all on function public.city_new_session(uuid) from public, anon, authenticated;
revoke all on function public.city_register(text,text) from public;
revoke all on function public.city_login(text,text) from public;
revoke all on function public.city_load(text) from public;
revoke all on function public.city_save(text,jsonb) from public;
grant execute on function public.city_register(text,text) to anon, authenticated;
grant execute on function public.city_login(text,text) to anon, authenticated;
grant execute on function public.city_load(text) to anon, authenticated;
grant execute on function public.city_save(text,jsonb) to anon, authenticated;
