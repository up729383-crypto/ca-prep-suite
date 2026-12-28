-- Question Bank access control.
-- Existing published question reads remain public; unpublished rows and all writes are admin-only.
-- Admin authorization uses the trusted JWT app_metadata claim: role = 'admin'.
alter table public.qa_items enable row level security;

drop policy if exists "qa_items_read_published_or_admin" on public.qa_items;
create policy "qa_items_read_published_or_admin"
on public.qa_items
for select
to anon, authenticated
using (
  published = true
  or (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
);

drop policy if exists "qa_items_admin_insert" on public.qa_items;
create policy "qa_items_admin_insert"
on public.qa_items
for insert
to authenticated
with check ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

drop policy if exists "qa_items_admin_update" on public.qa_items;
create policy "qa_items_admin_update"
on public.qa_items
for update
to authenticated
using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
with check ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

drop policy if exists "qa_items_admin_delete" on public.qa_items;
create policy "qa_items_admin_delete"
on public.qa_items
for delete
to authenticated
using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

-- Note: review any pre-existing qa_items policies. PostgreSQL permissive policies OR together;
-- remove/replace any older broad write policies before considering this table secured.
