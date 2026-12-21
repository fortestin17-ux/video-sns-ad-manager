-- 0001: Video system schema: accounts, members, videos, channels, recommendations, settings, audit log, access requests, RLS

set check_function_bodies = off;
set search_path = public, extensions;



--
-- Name: _ensure_profile(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public._ensure_profile() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO ''
    AS $$
begin
  insert into public.profiles (id, email, display_name)
  select u.id, u.email, split_part(u.email, '@', 1) from auth.users u where u.id = new.user_id
  on conflict (id) do nothing;
  return new;
end $$;


--
-- Name: _find_user(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public._find_user(p_login text) RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO ''
    AS $$
  select coalesce(
    (select id from public.profiles
      where lower(username) = lower(trim(p_login)) or lower(email) = lower(trim(p_login)) limit 1),
    (select id from auth.users where lower(email) = lower(trim(p_login)) limit 1));
$$;


--
-- Name: app_settings_touch(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.app_settings_touch() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO ''
    AS $$
begin
  new.updated_at := clock_timestamp();
  new.updated_by := auth.uid();
  return new;
end $$;


--
-- Name: delete_account(uuid); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.delete_account(p_user_id uuid) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO ''
    AS $$
begin
  if not public.is_admin() then raise exception 'admin only'; end if;
  if p_user_id is null or not exists (select 1 from auth.users where id = p_user_id) then raise exception 'no account'; end if;
  if p_user_id = auth.uid() then raise exception 'you cannot delete your own account'; end if;
  if exists (select 1 from public.members where user_id = p_user_id and is_admin)
     and (select count(*) from public.members where is_admin) <= 1 then
    raise exception 'cannot delete the last admin';
  end if;
  begin
    update public.access_requests set reviewed_by = null where reviewed_by = p_user_id;
    delete from auth.users where id = p_user_id;
  exception when foreign_key_violation then
    return 'in_use';
  end;
  return 'deleted';
end $$;


--
-- Name: get_my_access(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.get_my_access() RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO ''
    AS $$
  select jsonb_build_object(
    'id', p.id, 'email', p.email, 'username', p.username, 'displayName', p.display_name,
    'isActive', p.is_active,
    'isAdmin', public.is_admin(),
    'isMember', public.is_member())
  from public.profiles p
  where p.id = auth.uid();
$$;


--
-- Name: get_user_id_by_email(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.get_user_id_by_email(p_email text) RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO ''
    AS $$
  select id from auth.users where email = p_email limit 1;
$$;


--
-- Name: is_admin(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.is_admin() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO ''
    AS $$
  select exists (select 1 from public.members m
                   join public.profiles p on p.id = m.user_id
                  where m.user_id = auth.uid() and m.is_admin and p.is_active);
$$;


--
-- Name: is_member(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.is_member() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO ''
    AS $$
  select exists (select 1 from public.members m
                   join public.profiles p on p.id = m.user_id
                  where m.user_id = auth.uid() and p.is_active);
$$;


--
-- Name: list_access_requests(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.list_access_requests() RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO ''
    AS $$
  select case when public.is_admin() then
    coalesce((select jsonb_agg(jsonb_build_object(
        'id', r.id, 'userId', r.user_id,
        'email', r.email, 'username', r.username,
        'displayName', coalesce(r.full_name, r.username),
        'requestedAt', r.requested_at) order by r.requested_at)
      from public.access_requests r
      where r.status = 'pending_review' and r.user_id is not null), '[]'::jsonb)
  else '[]'::jsonb end;
$$;


--
-- Name: list_members(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.list_members() RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO ''
    AS $$
  select case when public.is_admin() then
    coalesce((select jsonb_agg(jsonb_build_object(
        'userId', p.id, 'email', case when p.email like '%@users.noemail.invalid' then null else p.email end,
        'username', p.username, 'displayName', p.display_name,
        'isAdmin', m.is_admin, 'isMember', true, 'isActive', p.is_active,
        'lastSignIn', u.last_sign_in_at) order by p.username)
      from public.members m
      join public.profiles p on p.id = m.user_id
      left join auth.users u on u.id = p.id), '[]'::jsonb)
  else '[]'::jsonb end;
$$;


--
-- Name: login_email(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.login_email(p_login text) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO ''
    AS $$
  select email from public.profiles
   where lower(username) = lower(trim(p_login)) and is_active limit 1;
$$;


--
-- Name: reject_access_request(uuid); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.reject_access_request(p_id uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO ''
    AS $$
begin
  if not public.is_admin() then raise exception 'admin only'; end if;
  update public.access_requests
     set status = 'rejected', reviewed_by = auth.uid(), reviewed_at = now()
   where id = p_id and status = 'pending_review';
end $$;


--
-- Name: remove_member(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.remove_member(p_login text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO ''
    AS $$
declare v_id uuid;
begin
  if auth.uid() is not null and not public.is_admin() then raise exception 'admin only'; end if;
  v_id := public._find_user(p_login);
  if v_id is null then raise exception 'no account %', p_login; end if;
  if exists (select 1 from public.members where user_id = v_id and is_admin)
     and (select count(*) from public.members where is_admin) <= 1 then
    raise exception 'cannot remove the last admin';
  end if;
  delete from public.members where user_id = v_id;
end $$;


--
-- Name: request_access(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.request_access() RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO ''
    AS $$
declare v_email text; v_name text; v_username text;
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  select lower(u.email),
         coalesce(u.raw_user_meta_data->>'full_name', u.raw_user_meta_data->>'name'),
         nullif(trim(u.raw_user_meta_data->>'username_requested'), '')
    into v_email, v_name, v_username
    from auth.users u where u.id = auth.uid();
  if v_email like '%@users.noemail.invalid' then v_email := null; else v_username := null; end if;

  -- a profile makes the username usable for sign-in lookups and reserves it
  insert into public.profiles (id, email, username, display_name)
  select u.id, u.email, v_username, coalesce(nullif(trim(v_name), ''), v_username, split_part(u.email, '@', 1))
    from auth.users u where u.id = auth.uid()
  on conflict (id) do update
    set username = coalesce(public.profiles.username, excluded.username),
        display_name = coalesce(public.profiles.display_name, excluded.display_name);

  insert into public.access_requests (user_id, email, full_name, username, requested_at, status, reviewed_by, reviewed_at)
  values (auth.uid(), v_email, v_name, v_username, now(), 'pending_review', null, null)
  on conflict (user_id) where user_id is not null do update
    set email = excluded.email, full_name = excluded.full_name, username = excluded.username,
        requested_at = now(), status = 'pending_review', reviewed_by = null, reviewed_at = null
    where public.access_requests.status <> 'approved';
end $$;


--
-- Name: set_member(text, boolean); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.set_member(p_login text, p_admin boolean DEFAULT false) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO ''
    AS $$
declare v_id uuid; v text := lower(trim(coalesce(p_login, '')));
begin
  if auth.uid() is not null and not public.is_admin() then raise exception 'admin only'; end if;
  v_id := public._find_user(p_login);
  if v_id is null then raise exception 'no account %', p_login; end if;
  if not coalesce(p_admin, false)
     and exists (select 1 from public.members where user_id = v_id and is_admin)
     and (select count(*) from public.members where is_admin) <= 1 then
    raise exception 'cannot demote the last admin';
  end if;
  insert into public.members (user_id, is_admin) values (v_id, coalesce(p_admin, false))
  on conflict (user_id) do update set is_admin = excluded.is_admin;
  update public.access_requests
     set status = 'approved', reviewed_by = auth.uid(), reviewed_at = now()
   where user_id = v_id and status = 'pending_review';
end $$;


--
-- Name: update_member(uuid, text, boolean); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.update_member(p_user_id uuid, p_display_name text DEFAULT NULL::text, p_active boolean DEFAULT NULL::boolean) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO ''
    AS $$
begin
  if not public.is_admin() then raise exception 'admin only'; end if;
  if not exists (select 1 from public.profiles where id = p_user_id) then raise exception 'no account'; end if;
  if p_active is false then
    if p_user_id = auth.uid() then raise exception 'you cannot deactivate your own account'; end if;
    if exists (select 1 from public.members where user_id = p_user_id and is_admin)
       and (select count(*) from public.members m join public.profiles p on p.id = m.user_id
             where m.is_admin and p.is_active and m.user_id <> p_user_id) = 0 then
      raise exception 'cannot deactivate the last admin';
    end if;
  end if;
  update public.profiles
     set display_name = coalesce(nullif(trim(p_display_name), ''), display_name),
         is_active    = coalesce(p_active, is_active)
   where id = p_user_id;
end $$;


--
-- Name: username_available(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.username_available(p_username text) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO ''
    AS $$
  select not (exists (select 1 from public.profiles where lower(username) = lower(trim(p_username)))
           or exists (select 1 from public.access_requests
                       where status = 'pending_review' and lower(username) = lower(trim(p_username))));
$$;




--
-- Name: access_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.access_requests (
    id uuid DEFAULT gen_random_uuid() CONSTRAINT access_requests_id_not_null NOT NULL,
    email text,
    requested_at timestamp with time zone DEFAULT now() CONSTRAINT access_requests_requested_at_not_null NOT NULL,
    status text DEFAULT 'pending_review'::text CONSTRAINT access_requests_status_not_null NOT NULL,
    reviewed_by uuid,
    reviewed_at timestamp with time zone,
    user_id uuid,
    full_name text,
    username text,
    CONSTRAINT access_requests_status_check CHECK ((status = ANY (ARRAY['pending_review'::text, 'approved'::text, 'rejected'::text])))
);


--
-- Name: accounts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.accounts (
    id text CONSTRAINT accounts_id_not_null NOT NULL,
    ch text CONSTRAINT accounts_ch_not_null NOT NULL,
    slot integer CONSTRAINT accounts_slot_not_null NOT NULL,
    name text DEFAULT ''::text,
    handle text DEFAULT ''::text,
    url text DEFAULT ''::text,
    follow bigint DEFAULT 0,
    owner text DEFAULT ''::text,
    "updatedAt" text DEFAULT ''::text,
    "updatedBy" text DEFAULT ''::text
);


--
-- Name: app_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_settings (
    key text CONSTRAINT app_settings_key_not_null NOT NULL,
    value jsonb CONSTRAINT app_settings_value_not_null NOT NULL,
    admin_only boolean DEFAULT true CONSTRAINT app_settings_admin_only_not_null NOT NULL,
    updated_at timestamp with time zone DEFAULT now() CONSTRAINT app_settings_updated_at_not_null NOT NULL,
    updated_by uuid DEFAULT auth.uid()
);


--
-- Name: audit_log; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_log (
    id bigint CONSTRAINT audit_log_id_not_null NOT NULL,
    who text,
    what text,
    detail text,
    at timestamp with time zone DEFAULT now() CONSTRAINT audit_log_at_not_null NOT NULL
);


--
-- Name: audit_log_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.audit_log ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.audit_log_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: connectors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.connectors (
    id text CONSTRAINT connectors_id_not_null NOT NULL,
    config jsonb DEFAULT '{}'::jsonb CONSTRAINT connectors_config_not_null NOT NULL
);


--
-- Name: members; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.members (
    user_id uuid CONSTRAINT members_user_id_not_null NOT NULL,
    is_admin boolean DEFAULT false CONSTRAINT members_is_admin_not_null NOT NULL,
    created_at timestamp with time zone DEFAULT now() CONSTRAINT members_created_at_not_null NOT NULL
);


--
-- Name: profiles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.profiles (
    id uuid NOT NULL,
    email text,
    username text,
    display_name text,
    is_active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: recos; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.recos (
    id text CONSTRAINT recos_id_not_null NOT NULL,
    vid text,
    kind text,
    expect integer DEFAULT 0,
    effort text DEFAULT ''::text,
    title text DEFAULT ''::text,
    basis text DEFAULT ''::text,
    action text DEFAULT ''::text,
    status text DEFAULT 'new'::text
);


--
-- Name: videos; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.videos (
    id text CONSTRAINT videos_id_not_null NOT NULL,
    title text CONSTRAINT videos_title_not_null NOT NULL,
    variant text DEFAULT ''::text,
    lang text DEFAULT 'KR'::text,
    creator text DEFAULT ''::text,
    date text DEFAULT ''::text,
    "group" text DEFAULT ''::text,
    keywords text[] DEFAULT '{}'::text[],
    platforms text[] DEFAULT '{}'::text[],
    views bigint DEFAULT 0,
    reach bigint DEFAULT 0,
    grade text DEFAULT '—'::text,
    score integer DEFAULT 0,
    expire text DEFAULT ''::text,
    "prevViews" bigint DEFAULT 0,
    "seoRank" integer DEFAULT 0,
    "seoPrev" integer DEFAULT 0,
    bookings integer DEFAULT 0,
    uploads jsonb DEFAULT '{}'::jsonb CONSTRAINT videos_uploads_not_null NOT NULL,
    "updatedAt" text DEFAULT ''::text,
    "updatedBy" text DEFAULT ''::text
);


--
-- Name: access_requests access_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.access_requests
    ADD CONSTRAINT access_requests_pkey PRIMARY KEY (id);


--
-- Name: accounts accounts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_pkey PRIMARY KEY (id);


--
-- Name: app_settings app_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_settings
    ADD CONSTRAINT app_settings_pkey PRIMARY KEY (key);


--
-- Name: audit_log audit_log_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_log
    ADD CONSTRAINT audit_log_pkey PRIMARY KEY (id);


--
-- Name: connectors connectors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.connectors
    ADD CONSTRAINT connectors_pkey PRIMARY KEY (id);


--
-- Name: members members_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.members
    ADD CONSTRAINT members_pkey PRIMARY KEY (user_id);


--
-- Name: profiles profiles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.profiles
    ADD CONSTRAINT profiles_pkey PRIMARY KEY (id);


--
-- Name: recos recos_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recos
    ADD CONSTRAINT recos_pkey PRIMARY KEY (id);


--
-- Name: videos videos_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.videos
    ADD CONSTRAINT videos_pkey PRIMARY KEY (id);


--
-- Name: access_requests_user_uq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX access_requests_user_uq ON public.access_requests USING btree (user_id) WHERE (user_id IS NOT NULL);


--
-- Name: ix_video_system_audit_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_video_system_audit_at ON public.audit_log USING btree (at DESC);


--
-- Name: profiles_username_uq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX profiles_username_uq ON public.profiles USING btree (lower(username)) WHERE (username IS NOT NULL);


--
-- Name: app_settings app_settings_touch; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER app_settings_touch BEFORE UPDATE ON public.app_settings FOR EACH ROW EXECUTE FUNCTION public.app_settings_touch();


--
-- Name: members members_ensure_profile; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER members_ensure_profile BEFORE INSERT ON public.members FOR EACH ROW EXECUTE FUNCTION public._ensure_profile();


--
-- Name: access_requests access_requests_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.access_requests
    ADD CONSTRAINT access_requests_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE;


--
-- Name: access_requests access_requests_reviewed_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.access_requests
    ADD CONSTRAINT access_requests_reviewed_by_fkey FOREIGN KEY (reviewed_by) REFERENCES auth.users(id);


--
-- Name: members members_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.members
    ADD CONSTRAINT members_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE;


--
-- Name: profiles profiles_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.profiles
    ADD CONSTRAINT profiles_id_fkey FOREIGN KEY (id) REFERENCES auth.users(id) ON DELETE CASCADE;


--
-- Name: access_requests; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.access_requests ENABLE ROW LEVEL SECURITY;

--
-- Name: accounts; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;

--
-- Name: accounts accounts_delete; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY accounts_delete ON public.accounts FOR DELETE TO authenticated USING (( SELECT public.is_admin() AS is_admin));


--
-- Name: accounts accounts_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY accounts_read ON public.accounts FOR SELECT TO authenticated USING (( SELECT public.is_member() AS is_member));


--
-- Name: accounts accounts_update; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY accounts_update ON public.accounts FOR UPDATE TO authenticated USING (( SELECT public.is_admin() AS is_admin)) WITH CHECK (( SELECT public.is_admin() AS is_admin));


--
-- Name: accounts accounts_write; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY accounts_write ON public.accounts FOR INSERT TO authenticated WITH CHECK (( SELECT public.is_admin() AS is_admin));


--
-- Name: app_settings; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.app_settings ENABLE ROW LEVEL SECURITY;

--
-- Name: app_settings app_settings_insert; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY app_settings_insert ON public.app_settings FOR INSERT TO authenticated WITH CHECK (( SELECT public.is_member() AS is_member));


--
-- Name: app_settings app_settings_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY app_settings_read ON public.app_settings FOR SELECT TO authenticated USING ((( SELECT public.is_admin() AS is_admin) OR ((NOT admin_only) AND ( SELECT public.is_member() AS is_member))));


--
-- Name: app_settings app_settings_update; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY app_settings_update ON public.app_settings FOR UPDATE TO authenticated USING (( SELECT public.is_member() AS is_member)) WITH CHECK (( SELECT public.is_member() AS is_member));


--
-- Name: audit_log; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.audit_log ENABLE ROW LEVEL SECURITY;

--
-- Name: audit_log audit_log_insert; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY audit_log_insert ON public.audit_log FOR INSERT TO authenticated WITH CHECK (( SELECT public.is_member() AS is_member));


--
-- Name: audit_log audit_log_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY audit_log_read ON public.audit_log FOR SELECT TO authenticated USING (( SELECT public.is_member() AS is_member));


--
-- Name: connectors; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.connectors ENABLE ROW LEVEL SECURITY;

--
-- Name: connectors connectors_delete; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY connectors_delete ON public.connectors FOR DELETE TO authenticated USING (( SELECT public.is_admin() AS is_admin));


--
-- Name: connectors connectors_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY connectors_read ON public.connectors FOR SELECT TO authenticated USING (( SELECT public.is_member() AS is_member));


--
-- Name: connectors connectors_update; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY connectors_update ON public.connectors FOR UPDATE TO authenticated USING (( SELECT public.is_admin() AS is_admin)) WITH CHECK (( SELECT public.is_admin() AS is_admin));


--
-- Name: connectors connectors_write; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY connectors_write ON public.connectors FOR INSERT TO authenticated WITH CHECK (( SELECT public.is_admin() AS is_admin));


--
-- Name: members; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;

--
-- Name: members members_self_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY members_self_read ON public.members FOR SELECT TO authenticated USING ((user_id = ( SELECT auth.uid() AS uid)));


--
-- Name: profiles; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

--
-- Name: recos; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.recos ENABLE ROW LEVEL SECURITY;

--
-- Name: recos recos_delete; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY recos_delete ON public.recos FOR DELETE TO authenticated USING (( SELECT public.is_member() AS is_member));


--
-- Name: recos recos_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY recos_read ON public.recos FOR SELECT TO authenticated USING (( SELECT public.is_member() AS is_member));


--
-- Name: recos recos_update; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY recos_update ON public.recos FOR UPDATE TO authenticated USING (( SELECT public.is_member() AS is_member)) WITH CHECK (( SELECT public.is_member() AS is_member));


--
-- Name: recos recos_write; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY recos_write ON public.recos FOR INSERT TO authenticated WITH CHECK (( SELECT public.is_member() AS is_member));


--
-- Name: videos; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.videos ENABLE ROW LEVEL SECURITY;

--
-- Name: videos videos_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY videos_read ON public.videos FOR SELECT TO authenticated USING (( SELECT public.is_member() AS is_member));


--
-- Name: videos videos_update; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY videos_update ON public.videos FOR UPDATE TO authenticated USING (( SELECT public.is_member() AS is_member)) WITH CHECK (( SELECT public.is_member() AS is_member));


--
-- Name: videos videos_write; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY videos_write ON public.videos FOR INSERT TO authenticated WITH CHECK (( SELECT public.is_member() AS is_member));


--
-- Name: SCHEMA public; Type: ACL; Schema: -; Owner: -
--



--
-- Name: FUNCTION _ensure_profile(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public._ensure_profile() FROM PUBLIC;


--
-- Name: FUNCTION _find_user(p_login text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public._find_user(p_login text) FROM PUBLIC;


--
-- Name: FUNCTION app_settings_touch(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.app_settings_touch() FROM PUBLIC;


--
-- Name: FUNCTION delete_account(p_user_id uuid); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.delete_account(p_user_id uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.delete_account(p_user_id uuid) TO authenticated;


--
-- Name: FUNCTION get_my_access(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.get_my_access() FROM PUBLIC;
GRANT ALL ON FUNCTION public.get_my_access() TO authenticated;


--
-- Name: FUNCTION get_user_id_by_email(p_email text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.get_user_id_by_email(p_email text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.get_user_id_by_email(p_email text) TO service_role;


--
-- Name: FUNCTION is_admin(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.is_admin() FROM PUBLIC;
GRANT ALL ON FUNCTION public.is_admin() TO authenticated;


--
-- Name: FUNCTION is_member(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.is_member() FROM PUBLIC;
GRANT ALL ON FUNCTION public.is_member() TO authenticated;


--
-- Name: FUNCTION list_access_requests(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.list_access_requests() FROM PUBLIC;
GRANT ALL ON FUNCTION public.list_access_requests() TO authenticated;


--
-- Name: FUNCTION list_members(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.list_members() FROM PUBLIC;
GRANT ALL ON FUNCTION public.list_members() TO authenticated;


--
-- Name: FUNCTION login_email(p_login text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.login_email(p_login text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.login_email(p_login text) TO anon;
GRANT ALL ON FUNCTION public.login_email(p_login text) TO authenticated;


--
-- Name: FUNCTION reject_access_request(p_id uuid); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.reject_access_request(p_id uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.reject_access_request(p_id uuid) TO authenticated;


--
-- Name: FUNCTION remove_member(p_login text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.remove_member(p_login text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.remove_member(p_login text) TO authenticated;


--
-- Name: FUNCTION request_access(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.request_access() FROM PUBLIC;
GRANT ALL ON FUNCTION public.request_access() TO authenticated;


--
-- Name: FUNCTION set_member(p_login text, p_admin boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.set_member(p_login text, p_admin boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION public.set_member(p_login text, p_admin boolean) TO authenticated;


--
-- Name: FUNCTION update_member(p_user_id uuid, p_display_name text, p_active boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.update_member(p_user_id uuid, p_display_name text, p_active boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION public.update_member(p_user_id uuid, p_display_name text, p_active boolean) TO authenticated;


--
-- Name: FUNCTION username_available(p_username text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.username_available(p_username text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.username_available(p_username text) TO anon;
GRANT ALL ON FUNCTION public.username_available(p_username text) TO authenticated;


--
-- Name: TABLE access_requests; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.access_requests TO service_role;


--
-- Name: TABLE accounts; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.accounts TO service_role;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.accounts TO authenticated;


--
-- Name: TABLE app_settings; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.app_settings TO service_role;
GRANT SELECT,INSERT,UPDATE ON TABLE public.app_settings TO authenticated;


--
-- Name: TABLE audit_log; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.audit_log TO service_role;
GRANT SELECT,INSERT ON TABLE public.audit_log TO authenticated;


--
-- Name: SEQUENCE audit_log_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON SEQUENCE public.audit_log_id_seq TO service_role;


--
-- Name: TABLE connectors; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.connectors TO service_role;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.connectors TO authenticated;


--
-- Name: TABLE members; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.members TO service_role;
GRANT SELECT ON TABLE public.members TO authenticated;


--
-- Name: TABLE recos; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.recos TO service_role;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.recos TO authenticated;


--
-- Name: TABLE videos; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.videos TO service_role;
GRANT SELECT,INSERT,UPDATE ON TABLE public.videos TO authenticated;


--
-- PostgreSQL database dump complete
--


