begin;
-- Keep the legacy Share Resources storage policy functional while limiting
-- this helper to signed-in users. Its SECURITY DEFINER body only checks
-- whether the two supplied users have an accepted friendship.
revoke all on function public.vault_connect_are_friends(uuid, uuid) from public, anon;
grant execute on function public.vault_connect_are_friends(uuid, uuid) to authenticated;
commit;
