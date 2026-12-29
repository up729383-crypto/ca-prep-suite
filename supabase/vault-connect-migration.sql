-- Vault Connect security migration
-- In-place: does not delete or copy shared_resources rows or Storage objects.
-- Review the preflight counts before applying.

-- 1) Preflight counts.
select kind, count(*) as resource_rows,
       count(*) filter (where kind = 'pdf' and coalesce(storage_path, '') = '') as pdf_rows_missing_storage_path
from public.shared_resources
group by kind
order by kind;

select count(*) as shared_pdfs_objects
from storage.objects
where bucket_id = 'shared-pdfs';

-- 2) Make the existing shared PDF bucket private; contents remain intact.
update storage.buckets
set public = false
where id = 'shared-pdfs';

-- 3) Check accepted friendships in either direction.
create or replace function public.vault_connect_are_friends(user_a uuid, user_b uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select user_a is not null
     and user_b is not null
     and exists (
       select 1
       from public.friend_requests fr
       where fr.status = 'accepted'
         and (
           (fr.from_id = user_a and fr.to_id = user_b)
           or
           (fr.from_id = user_b and fr.to_id = user_a)
         )
     );
$$;

revoke all on function public.vault_connect_are_friends(uuid, uuid) from public;
grant execute on function public.vault_connect_are_friends(uuid, uuid) to authenticated;

-- 4) Apply owner/accepted-friend-only access to shared resource rows.
alter table public.shared_resources enable row level security;

do $$
declare p record;
begin
  for p in
    select policyname
    from pg_policies
    where schemaname = 'public'
      and tablename = 'shared_resources'
  loop
    execute format('drop policy if exists %I on public.shared_resources', p.policyname);
  end loop;
end
$$;

create policy "vault_connect_read_owner_or_accepted_friends"
on public.shared_resources
for select
to authenticated
using (
  auth.uid() = uploader_id
  or public.vault_connect_are_friends(auth.uid(), uploader_id)
);

create policy "vault_connect_insert_own"
on public.shared_resources
for insert
to authenticated
with check (auth.uid() = uploader_id);

create policy "vault_connect_update_own"
on public.shared_resources
for update
to authenticated
using (auth.uid() = uploader_id)
with check (auth.uid() = uploader_id);

create policy "vault_connect_delete_own"
on public.shared_resources
for delete
to authenticated
using (auth.uid() = uploader_id);

-- 5) Remove old Storage policies that mention shared-pdfs only.
-- Policies for ca-study-pdfs are not touched.
do $$
declare p record;
begin
  for p in
    select policyname
    from pg_policies
    where schemaname = 'storage'
      and tablename = 'objects'
      and (
        coalesce(qual, '') ilike '%shared-pdfs%'
        or coalesce(with_check, '') ilike '%shared-pdfs%'
      )
  loop
    execute format('drop policy if exists %I on storage.objects', p.policyname);
  end loop;
end
$$;

create policy "vault_connect_read_owner_or_accepted_friends"
on storage.objects
for select
to authenticated
using (
  bucket_id = 'shared-pdfs'
  and (
    (storage.foldername(name))[1] = auth.uid()::text
    or public.vault_connect_are_friends(
      auth.uid(),
      case
        when (storage.foldername(name))[1] ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        then ((storage.foldername(name))[1])::uuid
        else null
      end
    )
  )
);

create policy "vault_connect_upload_own_folder"
on storage.objects
for insert
to authenticated
with check (
  bucket_id = 'shared-pdfs'
  and (storage.foldername(name))[1] = auth.uid()::text
);

create policy "vault_connect_update_own_folder"
on storage.objects
for update
to authenticated
using (
  bucket_id = 'shared-pdfs'
  and (storage.foldername(name))[1] = auth.uid()::text
)
with check (
  bucket_id = 'shared-pdfs'
  and (storage.foldername(name))[1] = auth.uid()::text
);

create policy "vault_connect_delete_own_folder"
on storage.objects
for delete
to authenticated
using (
  bucket_id = 'shared-pdfs'
  and (storage.foldername(name))[1] = auth.uid()::text
);

-- 6) Post-migration counts; compare with preflight. They should be unchanged.
select kind, count(*) as resource_rows,
       count(*) filter (where kind = 'pdf' and coalesce(storage_path, '') = '') as pdf_rows_missing_storage_path
from public.shared_resources
group by kind
order by kind;

select count(*) as shared_pdfs_objects
from storage.objects
where bucket_id = 'shared-pdfs';
