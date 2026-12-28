-- CA Prep Suite: publish workflow for Question Bank
-- Run this in the Supabase SQL Editor before deploying the matching frontend.
-- Existing rows stay visible; new uploader rows explicitly set published=false.
alter table public.qa_items
  add column if not exists published boolean not null default true;
create index if not exists qa_items_published_subject_idx
  on public.qa_items (published, subject, chapter);
