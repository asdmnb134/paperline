-- Paperline online accounts (Supabase / Postgres).
-- Paste this whole file into Supabase > SQL Editor > New query, then press Run. Running it again is safe.
-- Usernames + passwords only. Passwords are stored as bcrypt hashes; log-in tokens are stored as SHA-256 hashes.
-- The tables are locked (row level security with no policies); the website can only use the functions below.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.pl_accounts (
  key      text primary key,              -- lowercase username
  username text not null,
  pw_hash  text not null,
  state    jsonb,                         -- everything the app saves: balance, bets, favorites, settings
  rev      integer not null default 0,    -- goes up on every save, so two devices can't overwrite each other
  fails    integer not null default 0,
  fail_at  timestamptz,
  created  timestamptz not null default now(),
  saved    timestamptz
);
create table if not exists public.pl_sessions (
  token_hash text primary key,
  key        text not null references public.pl_accounts(key) on delete cascade,
  created    timestamptz not null default now(),
  seen       timestamptz not null default now()
);
alter table public.pl_accounts enable row level security;
alter table public.pl_sessions enable row level security;
revoke all on public.pl_accounts, public.pl_sessions from anon, authenticated;

create or replace function public.pl_new_session(k text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare t text := encode(gen_random_bytes(32), 'hex');
begin
  insert into pl_sessions(token_hash, key) values (encode(digest(t, 'sha256'), 'hex'), k);
  return t;
end $$;
revoke all on function public.pl_new_session(text) from public, anon, authenticated;

create or replace function public.pl_who(p_token text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare k text;
begin
  update pl_sessions set seen = now()
   where token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex') and seen > now() - interval '90 days'
   returning key into k;
  return k;
end $$;
revoke all on function public.pl_who(text) from public, anon, authenticated;

create or replace function public.pl_signup(p_username text, p_password text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare k text := lower(trim(p_username)); u text := trim(p_username);
begin
  if u !~ '^[A-Za-z0-9_.-]{3,20}$' then return json_build_object('error', 'Usernames are 3–20 letters, numbers, dots, dashes or underscores.'); end if;
  if length(coalesce(p_password, '')) < 6 or length(p_password) > 100 then return json_build_object('error', 'Passwords need at least 6 characters.'); end if;
  if exists (select 1 from pl_accounts where key = k) then return json_build_object('error', 'That username is taken.'); end if;
  insert into pl_accounts(key, username, pw_hash) values (k, u, crypt(p_password, gen_salt('bf', 10)));
  return json_build_object('token', pl_new_session(k), 'username', u, 'rev', 0, 'state', null);
exception when unique_violation then
  return json_build_object('error', 'That username is taken.');
end $$;

create or replace function public.pl_login(p_username text, p_password text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare a pl_accounts;
begin
  select * into a from pl_accounts where key = lower(trim(p_username));
  if a.key is null then
    perform crypt(coalesce(p_password, ''), gen_salt('bf', 10));  -- same work as a real check
    return json_build_object('error', 'Wrong username or password.');
  end if;
  if a.fails >= 5 and a.fail_at > now() - interval '1 minute' then
    return json_build_object('error', 'Too many tries. Wait a minute, then try again.');
  end if;
  if a.pw_hash <> crypt(coalesce(p_password, ''), a.pw_hash) then
    update pl_accounts set fails = case when fail_at > now() - interval '1 minute' then fails + 1 else 1 end, fail_at = now() where key = a.key;
    return json_build_object('error', 'Wrong username or password.');
  end if;
  update pl_accounts set fails = 0 where key = a.key;
  return json_build_object('token', pl_new_session(a.key), 'username', a.username, 'rev', a.rev, 'state', a.state);
end $$;

create or replace function public.pl_logout(p_token text) returns json
language plpgsql security definer set search_path = public, extensions as $$
begin
  delete from pl_sessions where token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
  return json_build_object('ok', true);
end $$;

create or replace function public.pl_load(p_token text, p_rev integer) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare k text := pl_who(p_token); a pl_accounts;
begin
  if k is null then return json_build_object('error', 'Please log in again.', 'code', 401); end if;
  select * into a from pl_accounts where key = k;
  if a.rev = p_rev then return json_build_object('rev', a.rev); end if;
  return json_build_object('rev', a.rev, 'state', a.state);
end $$;

create or replace function public.pl_save(p_token text, p_state jsonb, p_base integer) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare k text := pl_who(p_token); r integer; a pl_accounts;
begin
  if k is null then return json_build_object('error', 'Please log in again.', 'code', 401); end if;
  if p_state is null or jsonb_typeof(p_state) <> 'object' then return json_build_object('error', 'Nothing to save.'); end if;
  if octet_length(p_state::text) > 2000000 then return json_build_object('error', 'Save is too large.'); end if;
  update pl_accounts set state = p_state, rev = rev + 1, saved = now() where key = k and rev = p_base returning rev into r;
  if r is null then
    select * into a from pl_accounts where key = k;
    return json_build_object('error', 'Changed on another device.', 'code', 409, 'rev', a.rev, 'state', a.state);
  end if;
  return json_build_object('rev', r);
end $$;

grant execute on function public.pl_signup(text, text), public.pl_login(text, text), public.pl_logout(text),
  public.pl_load(text, integer), public.pl_save(text, jsonb, integer) to anon, authenticated;
