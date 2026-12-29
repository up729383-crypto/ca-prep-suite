-- Direct one-to-one messaging and resource sharing.
-- This migration is additive: it does not alter or delete shared_resources,
-- the existing shared-pdfs bucket, or any historical resource objects.

begin;

create table if not exists public.channels (
  id uuid primary key default gen_random_uuid(),
  type text not null default 'direct' check (type = 'direct'),
  direct_user_a uuid not null references auth.users(id) on delete cascade,
  direct_user_b uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  constraint channels_distinct_direct_users check (direct_user_a <> direct_user_b),
  constraint channels_canonical_pair check (direct_user_a < direct_user_b),
  constraint channels_unique_direct_pair unique (direct_user_a, direct_user_b)
);

create table if not exists public.channel_members (
  channel_id uuid not null references public.channels(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (channel_id, user_id)
);

create table if not exists public.messages (
  id uuid primary key default gen_random_uuid(),
  channel_id uuid not null references public.channels(id) on delete cascade,
  sender_id uuid not null references auth.users(id) on delete cascade,
  content text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists messages_channel_created_idx
  on public.messages(channel_id, created_at desc);
create index if not exists channel_members_user_idx
  on public.channel_members(user_id, channel_id);

create table if not exists public.message_resources (
  id uuid primary key default gen_random_uuid(),
  message_id uuid not null references public.messages(id) on delete cascade,
  resource_type text not null check (resource_type in ('pdf', 'link')),
  title text not null,
  url text,
  storage_path text,
  created_at timestamptz not null default now(),
  constraint message_resources_valid_target check (
    (resource_type = 'link' and url is not null and length(trim(url)) > 0 and storage_path is null)
    or
    (resource_type = 'pdf' and storage_path is not null and length(trim(storage_path)) > 0)
  )
);

create index if not exists message_resources_message_idx
  on public.message_resources(message_id);

-- Accepted friendship is required to create a new direct conversation.
create or replace function public.dm_are_friends(p_user_a uuid, p_user_b uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.friend_requests fr
    where fr.status = 'accepted'
      and ((fr.from_id = p_user_a and fr.to_id = p_user_b)
        or (fr.from_id = p_user_b and fr.to_id = p_user_a))
  );
$$;

-- Only allow policies/callers to test the current user's own membership.
create or replace function public.dm_is_channel_member(p_channel_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $
  select exists (
    select 1 from public.channel_members cm
    where cm.channel_id = p_channel_id and cm.user_id = auth.uid()
  );
$;

-- Atomic, idempotent channel creation. The pair is stored in canonical UUID order.
create or replace function public.create_direct_channel(p_other_user uuid)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_me uuid := auth.uid();
  v_a uuid;
  v_b uuid;
  v_channel_id uuid;
begin
  if v_me is null then
    raise exception 'Authentication required';
  end if;
  if p_other_user is null or p_other_user = v_me then
    raise exception 'Choose another user';
  end if;
  if not public.dm_are_friends(v_me, p_other_user) then
    raise exception 'Direct messaging is available only between accepted friends';
  end if;

  if v_me < p_other_user then
    v_a := v_me; v_b := p_other_user;
  else
    v_a := p_other_user; v_b := v_me;
  end if;

  insert into public.channels(type, direct_user_a, direct_user_b)
  values ('direct', v_a, v_b)
  on conflict (direct_user_a, direct_user_b) do nothing
  returning id into v_channel_id;

  if v_channel_id is null then
    select id into v_channel_id
    from public.channels
    where direct_user_a = v_a and direct_user_b = v_b;
  end if;

  insert into public.channel_members(channel_id, user_id)
  values (v_channel_id, v_a), (v_channel_id, v_b)
  on conflict do nothing;

  return v_channel_id;
end;
$$;

alter table public.channels enable row level security;
alter table public.channel_members enable row level security;
alter table public.messages enable row level security;
alter table public.message_resources enable row level security;

drop policy if exists "dm_channels_select_member" on public.channels;
create policy "dm_channels_select_member" on public.channels
for select to authenticated
using (public.dm_is_channel_member(id));

drop policy if exists "dm_members_select_self_or_peer" on public.channel_members;
create policy "dm_members_select_self_or_peer" on public.channel_members
for select to authenticated
using (public.dm_is_channel_member(channel_id));

drop policy if exists "dm_messages_select_member" on public.messages;
create policy "dm_messages_select_member" on public.messages
for select to authenticated
using (public.dm_is_channel_member(channel_id));

drop policy if exists "dm_messages_insert_member" on public.messages;
create policy "dm_messages_insert_member" on public.messages
for insert to authenticated
with check (
  sender_id = auth.uid()
  and public.dm_is_channel_member(channel_id)
);

drop policy if exists "dm_messages_update_sender" on public.messages;
create policy "dm_messages_update_sender" on public.messages
for update to authenticated
using (sender_id = auth.uid() and public.dm_is_channel_member(channel_id))
with check (sender_id = auth.uid() and public.dm_is_channel_member(channel_id));

drop policy if exists "dm_messages_delete_sender" on public.messages;
create policy "dm_messages_delete_sender" on public.messages
for delete to authenticated
using (sender_id = auth.uid() and public.dm_is_channel_member(channel_id));

drop policy if exists "dm_resources_select_member" on public.message_resources;
create policy "dm_resources_select_member" on public.message_resources
for select to authenticated
using (
  exists (
    select 1 from public.messages m
    where m.id = message_id and public.dm_is_channel_member(m.channel_id)
  )
);

drop policy if exists "dm_resources_insert_sender" on public.message_resources;
create policy "dm_resources_insert_sender" on public.message_resources
for insert to authenticated
with check (
  exists (
    select 1 from public.messages m
    where m.id = message_id
      and m.sender_id = auth.uid()
      and public.dm_is_channel_member(m.channel_id)
  )
);

drop policy if exists "dm_resources_delete_sender" on public.message_resources;
create policy "dm_resources_delete_sender" on public.message_resources
for delete to authenticated
using (
  exists (
    select 1 from public.messages m
    where m.id = message_id
      and m.sender_id = auth.uid()
      and public.dm_is_channel_member(m.channel_id)
  )
);

-- Enforce resource metadata integrity against its parent message and channel.
create or replace function public.dm_validate_message_resource()
returns trigger
language plpgsql
security definer
set search_path = public
as $
declare v_channel_id uuid;
begin
  select channel_id into v_channel_id from public.messages where id = new.message_id;
  if v_channel_id is null then raise exception 'Message not found'; end if;
  if new.title is null or length(trim(new.title)) = 0 or length(new.title) > 255 then
    raise exception 'Resource title must be 1 to 255 characters';
  end if;
  if new.resource_type = 'link' then
    if new.url !~* '^https?://' or new.storage_path is not null then
      raise exception 'Links must use an HTTP or HTTPS URL only';
    end if;
  elsif new.resource_type = 'pdf' then
    if new.url is not null
      or split_part(new.storage_path, '/', 1) <> v_channel_id::text
      or split_part(new.storage_path, '/', 2) <> auth.uid()::text
      or split_part(new.storage_path, '/', 3) = ''
      or split_part(new.storage_path, '/', 4) <> '' then
      raise exception 'PDF path must be inside this channel and owned by the sender';
    end if;
  end if;
  return new;
end;
$;
drop trigger if exists dm_validate_message_resource_trigger on public.message_resources;
create trigger dm_validate_message_resource_trigger
before insert or update on public.message_resources
for each row execute function public.dm_validate_message_resource();

-- A separate private bucket keeps all historical shared-pdfs objects untouched.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('message-resources', 'message-resources', false, 20971520, array['application/pdf'])
on conflict (id) do nothing;

update storage.buckets
set public = false, file_size_limit = 20971520, allowed_mime_types = array['application/pdf']
where id = 'message-resources';

drop policy if exists "dm_storage_select_member" on storage.objects;
create policy "dm_storage_select_member" on storage.objects
for select to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

drop policy if exists "dm_storage_insert_member" on storage.objects;
create policy "dm_storage_insert_member" on storage.objects
for insert to authenticated
with check (
  bucket_id = 'message-resources'
  and split_part(name, '/', 2) = auth.uid()::text
  and split_part(name, '/', 3) <> ''
  and split_part(name, '/', 4) = ''
  and case when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}

drop policy if exists "dm_storage_update_member" on storage.objects;
create policy "dm_storage_update_member" on storage.objects
for update to authenticated
using (
  bucket_id = 'message-resources'
  and split_part(name, '/', 2) = auth.uid()::text
  and case when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and split_part(name, '/', 2) = auth.uid()::text
  and case when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_validate_message_resource() from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

do $ begin
  alter publication supabase_realtime add table public.messages;
  alter publication supabase_realtime add table public.message_resources;
exception when duplicate_object then null;
end $;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
);

drop policy if exists "dm_storage_update_member" on storage.objects;
create policy "dm_storage_update_member" on storage.objects
for update to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
)
with check (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
)
with check (
  bucket_id = 'message-resources'
  and split_part(name, '/', 2) = auth.uid()::text
  and case when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
);

drop policy if exists "dm_storage_update_member" on storage.objects;
create policy "dm_storage_update_member" on storage.objects
for update to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
)
with check (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
);

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
);

drop policy if exists "dm_storage_update_member" on storage.objects;
create policy "dm_storage_update_member" on storage.objects
for update to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
)
with check (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
);

drop policy if exists "dm_storage_update_member" on storage.objects;
create policy "dm_storage_update_member" on storage.objects
for update to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
)
with check (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
)
with check (
  bucket_id = 'message-resources'
  and split_part(name, '/', 2) = auth.uid()::text
  and case when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
);

drop policy if exists "dm_storage_update_member" on storage.objects;
create policy "dm_storage_update_member" on storage.objects
for update to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
)
with check (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
);

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;

    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid) else false end
);

drop policy if exists "dm_storage_update_member" on storage.objects;
create policy "dm_storage_update_member" on storage.objects
for update to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
)
with check (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

drop policy if exists "dm_storage_delete_member" on storage.objects;
create policy "dm_storage_delete_member" on storage.objects
for delete to authenticated
using (
  bucket_id = 'message-resources'
  and case
    when split_part(name, '/', 1) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then public.dm_is_channel_member(split_part(name, '/', 1)::uuid)
    else false
  end
);

revoke all on function public.dm_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.dm_is_channel_member(uuid) from public, anon;
revoke all on function public.create_direct_channel(uuid) from public, anon;
grant execute on function public.dm_is_channel_member(uuid) to authenticated;
grant execute on function public.create_direct_channel(uuid) to authenticated;

grant select on public.channels, public.channel_members, public.messages, public.message_resources to authenticated;
grant insert, update, delete on public.messages to authenticated;
grant insert, delete on public.message_resources to authenticated;

commit;
