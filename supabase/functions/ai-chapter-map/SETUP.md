# Automatic AI chapter mapping setup

The uploader calls the Supabase Edge Function `ai-chapter-map`. The Gemini key is kept server-side and is never placed in the public HTML.

## One-time setup

1. Create a Gemini API key in Google AI Studio: https://aistudio.google.com/apikey
2. In Supabase Dashboard, open **Project Settings → Edge Functions → Secrets** (or use the Supabase CLI) and add:
   - `GEMINI_API_KEY` = your Gemini API key
3. Deploy this function from the repository root:
   ```sh
   supabase login
   supabase link --project-ref xrkzpwxioutcsablevrw
   supabase functions deploy ai-chapter-map
   ```
   The function uses the platform-provided `SUPABASE_URL` and `SUPABASE_ANON_KEY` environment values and verifies the caller's Supabase session plus `app_metadata.role === "admin"`.
4. Open the uploader, sign in as admin, upload a PDF and click **Automatic AI Mapping**.

## Notes

- Gemini model: `gemini-3.8-flash`; check current free-tier availability and quotas in Google AI Studio.
- Requests are batched at 18 questions to keep payload sizes manageable.
- AI suggestions are only previews. The existing Save action writes rows as unpublished, and manual mappings are never overwritten.
- Free-tier quotas can change. Google may use content submitted through its free tier to improve its products; do not send confidential or personal data unless you have reviewed Google's terms.
