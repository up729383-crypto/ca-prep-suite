-- Optimize direct-messaging RLS identity checks.
-- Keep this migration scoped to the new messaging tables; legacy policies are untouched.

begin;

drop policy if exists dm_messages_insert_member on public.messages;
create policy dm_messages_insert_member on public.messages
for insert to authenticated with check (
  sender_id = (select auth.uid()) and public.dm_is_channel_member(channel_id)
);

drop policy if exists dm_messages_update_sender on public.messages;
create policy dm_messages_update_sender on public.messages
for update to authenticated
using (sender_id = (select auth.uid()) and public.dm_is_channel_member(channel_id))
with check (sender_id = (select auth.uid()) and public.dm_is_channel_member(channel_id));

drop policy if exists dm_messages_delete_sender on public.messages;
create policy dm_messages_delete_sender on public.messages
for delete to authenticated
using (sender_id = (select auth.uid()) and public.dm_is_channel_member(channel_id));

drop policy if exists dm_resources_insert_sender on public.message_resources;
create policy dm_resources_insert_sender on public.message_resources
for insert to authenticated with check (
  exists (
    select 1 from public.messages m
    where m.id = message_id and m.sender_id = (select auth.uid())
      and public.dm_is_channel_member(m.channel_id)
  )
);

drop policy if exists dm_resources_delete_sender on public.message_resources;
create policy dm_resources_delete_sender on public.message_resources
for delete to authenticated using (
  exists (
    select 1 from public.messages m
    where m.id = message_resources.message_id and m.sender_id = (select auth.uid())
      and public.dm_is_channel_member(m.channel_id)
  )
);

commit;
