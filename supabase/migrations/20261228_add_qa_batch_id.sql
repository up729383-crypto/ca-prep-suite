-- Give each uploader save operation a stable identity so History never
-- merges separate PDFs that happen to share subject/source/attempt.
alter table public.qa_items
  add column if not exists batch_id uuid;

create index if not exists qa_items_batch_id_idx
  on public.qa_items (batch_id)
  where batch_id is not null;
