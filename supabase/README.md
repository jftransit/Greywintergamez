# Greywinter City Builder — Supabase setup

This branch adds the database schema for player accounts and online city saves. It does not contain project credentials.

## Create the free project
1. Create a project at https://supabase.com/dashboard (Free plan).
2. Choose a strong database password and keep it private.
3. Open SQL Editor → New query.
4. Paste the full contents of `supabase/schema.sql` and run it.
5. Open Project Settings → API. Copy the Project URL and the publishable/anon key.
6. Send the Project URL and publishable/anon key to the developer chat so the game client can be connected.

Never share the database password or service_role/secret key. The browser only uses the publishable/anon key. The SQL creates bcrypt-hashed 4-digit PINs, login lockouts after repeated failures, random 30-day sessions, and per-account JSON city saves. Usernames are 1–8 lowercase letters.

## Important
A 4-digit PIN has limited security. The database rate-limits failed logins by locking the account for 15 minutes after 8 consecutive failures. Do not reuse a PIN from another account or service.
