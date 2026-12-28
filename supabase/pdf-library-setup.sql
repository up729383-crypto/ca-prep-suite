insert into storage.buckets (id,name,public,file_size_limit,allowed_mime_types)
values ('ca-study-pdfs','ca-study-pdfs',false,52428800,array['application/pdf'])
on conflict (id) do update set public=false,file_size_limit=52428800,allowed_mime_types=array['application/pdf'];

drop policy if exists "CA admins manage study PDFs" on storage.objects;
create policy "CA admins manage study PDFs" on storage.objects for all to authenticated
using (bucket_id='ca-study-pdfs' and (auth.jwt()->'app_metadata'->>'role')='admin')
with check (bucket_id='ca-study-pdfs' and (auth.jwt()->'app_metadata'->>'role')='admin');
