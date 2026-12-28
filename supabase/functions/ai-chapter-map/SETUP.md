# AI chapter mapping backend (dormant)

This Edge Function source is retained for possible future use. The current CA Prep Suite frontend does not expose or call AI chapter mapping.

## Current status
- The function was previously deployed to Supabase project `xrkzpwxioutcsablevrw`.
- Keep the existing `GEMINI_API_KEY` secret in Supabase; never commit the key to GitHub.
- The previous runtime attempt returned Supabase error 546 (`WORKER_RESOURCE_LIMIT`). The cause was not diagnosed from logs.
- The configured Gemini model ID (`gemini-3.8-flash`) has not been verified. Confirm a currently supported model before any future deployment or reactivation.

## Future reactivation checklist
1. Review Supabase function logs and resolve the prior resource-limit issue.
2. Verify the Gemini model ID and API request format against current Gemini documentation.
3. Test with a small batch in a non-production environment.
4. Review admin authorization and input/output validation.
5. Only then reconnect a frontend workflow and deploy intentionally.

Do not assume this archived source is currently working or redeploy it without that review.
