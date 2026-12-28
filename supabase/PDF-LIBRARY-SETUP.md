# PDF Library and external AI prompt setup

Run `pdf-library-setup.sql` once in the Supabase SQL Editor for project `xrkzpwxioutcsablevrw`.

The uploader uses a private Storage bucket `ca-study-pdfs`, PDF-only, with a 50 MB per-file limit. Only authenticated users whose JWT has `app_metadata.role = admin` can list, upload, preview, download or delete. Preview/download links expire after one hour.

The Standard Prompt is built locally from the selected subject's chapter list and extracted Q&A. No AI request is made by the app. Copy the prompt to an external AI, then paste mapping lines (for example `1a 3`, `1b 5`, `2a_or 4`) into Manual Chapter List and click Apply Chapters.
