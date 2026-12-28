-- Store the main chapter and all applicable chapters without changing existing chapter filtering.
alter table public.qa_items
  add column if not exists primary_chapter text,
  add column if not exists chapters text[] not null default '{}';

-- Backfill existing rows so old questions retain their current chapter mapping.
update public.qa_items
set primary_chapter = coalesce(primary_chapter, chapter),
    chapters = case
      when cardinality(chapters) = 0 and chapter is not null then array[chapter]
      else chapters
    end
where primary_chapter is null or cardinality(chapters) = 0;
