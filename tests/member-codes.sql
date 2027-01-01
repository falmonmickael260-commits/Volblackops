-- Vérifier bo_request sur des tables temporaires vides, sans toucher aux comptes.
begin;
set local plpgsql.check_asserts=on;
create temp table blackops_accounts (like public.blackops_accounts including all);
create temp table blackops_sessions (like public.blackops_sessions including all);
create temp table blackops_login_attempts (like public.blackops_login_attempts including all);
create temp table bo_log (like public.bo_log including all);
create temp table bo_requests (like public.bo_requests including all);
create temp table attack_stock (like public.attack_stock including all);
create temp table fake_stock_views (like public.fake_stock_views including all);
create temp table stock_events (like public.stock_events including all);
create temp table device_sessions (like public.device_sessions including all);
set local search_path=pg_temp,pg_catalog;
do $clone$
declare src text;
begin
 select prosrc into strict src from pg_proc where oid='public.bo_request(text,text,jsonb)'::regprocedure;
 execute format('create function pg_temp.bo_request(op text, tok text, b jsonb) returns jsonb language plpgsql security invoker set search_path=pg_temp,pg_catalog as %L',src);
end $clone$;
do $checks$
declare
 admin_id uuid; member_id uuid; other_id uuid; request_id bigint;
 r jsonb; first_pin text; new_pin text; other_pin text;
 device jsonb := '{"device":"Fixture","os":"Test","browser":"Test","ip":"test-ip","fp":"test-device"}';
begin
 insert into pg_temp.blackops_accounts(pseudo,role,code_hash) values
  ('FIXTURE_ADMIN','admin',extensions.crypt('012345678901',extensions.gen_salt('bf',6))) returning id into admin_id;
 r:=pg_temp.bo_request('login','admin-fixture',device||'{"code":"012345678901"}');
 assert r->'account'->>'id'=admin_id::text, 'legacy login';
 assert pg_temp.bo_request('create','missing','{"pseudo":"EXAMPLE"}')->>'status'='401';
 assert pg_temp.bo_request('reset','admin-fixture',jsonb_build_object('id',admin_id))->>'status'='403';
 r:=pg_temp.bo_request('create','admin-fixture','{"pseudo":"EXAMPLE","pin":"untrusted"}');
 member_id:=(r->>'id')::uuid;
 first_pin:=r->>'code';
 assert first_pin ~ '^[0-9]{4}$' and jsonb_typeof(r->'code')='string', 'creation';
 r:=pg_temp.bo_request('create','admin-fixture','{"pseudo":"EXAMPLE2"}');
 other_id:=(r->>'id')::uuid; other_pin:=r->>'code';
 assert other_pin ~ '^[0-9]{4}$' and other_pin<>first_pin;
 r:=pg_temp.bo_request('reserves','admin-fixture','{}');
 assert exists(select from jsonb_array_elements(r->'players') x where x->>'id'=member_id::text
  and x->>'has_login'='false' and x->>'last_event' is null);
 r:=pg_temp.bo_request('login','member-fixture',device||jsonb_build_object('code',first_pin));
 assert r->'account'->>'id'=member_id::text, 'first device is registered directly';
 assert not exists(select from pg_temp.bo_requests where member=member_id);
 assert exists(select from pg_temp.bo_log where actor=member_id and alert and kind='Nouvel appareil');
 r:=pg_temp.bo_request('login','same-device',device||jsonb_build_object('code',first_pin));
 assert r->'account'->>'id'=member_id::text;
 for i in 1..2 loop
  r:=pg_temp.bo_request('login','pending',device||jsonb_build_object('code',first_pin,'fp','new-phone'));
  assert r->>'status'='403' and not r?'account', 'second device requires approval';
 end loop;
 select alert_id into strict request_id from pg_temp.bo_requests where member=member_id and state='pending';
 assert pg_temp.bo_request('approve','member-fixture',jsonb_build_object('request',request_id))->>'status'='403';
 assert pg_temp.bo_request('approve','admin-fixture',jsonb_build_object('request',request_id))='{}'::jsonb;
 r:=pg_temp.bo_request('login','approved-device',device||jsonb_build_object('code',first_pin,'fp','new-phone'));
 assert r->'account'->>'id'=member_id::text;
 assert (select state='used' from pg_temp.bo_requests where alert_id=request_id);
 assert pg_temp.bo_request('reserves','member-fixture','{}')->>'status'='403';
 r:=pg_temp.bo_request('dashboard','admin-fixture','{}');
 assert exists(select from jsonb_array_elements(r->'players') x where x->>'id'=member_id::text
  and x->>'has_login'='true' and x->>'last_event' is null);
 insert into pg_temp.stock_events(account_id,changed_by,previous_stock,new_stock,delta,event_type)
  values(other_id,admin_id,4,0,-4,'admin_adjustment');
 for i in 1..2 loop
  assert pg_temp.bo_request('stock','member-fixture','{"expected":0,"stock":0}')='{}'::jsonb;
 end loop;
 assert (select count(*)=1 from pg_temp.stock_events where account_id=member_id);
 r:=pg_temp.bo_request('reserves','admin-fixture','{}');
 assert exists(select from jsonb_array_elements(r->'players') x where x->>'id'=member_id::text
  and x->>'current_stock'='0' and x->>'last_event'='player_declaration');
 assert exists(select from jsonb_array_elements(r->'players') x where x->>'id'=other_id::text
  and x->>'has_login'='false' and x->>'last_event'='admin_adjustment');
 update pg_temp.attack_stock set current_stock=82 where account_id=member_id;
 assert pg_temp.bo_request('stock','member-fixture','{"expected":0,"stock":0}')->>'status'='409';
 assert pg_temp.bo_request('reset','member-fixture',jsonb_build_object('id',other_id))->>'status'='403';
 r:=pg_temp.bo_request('reset','admin-fixture',jsonb_build_object('id',member_id,'pin','untrusted'));
 new_pin:=r->>'code';
 assert new_pin ~ '^[0-9]{4}$' and new_pin not in (first_pin,other_pin) and jsonb_typeof(r->'code')='string', 'reset';
 assert pg_temp.bo_request('pulse','member-fixture','{}')->>'status'='401';
 assert pg_temp.bo_request('login','expired',device||jsonb_build_object('code',first_pin))->>'status'='401';
 r:=pg_temp.bo_request('login','renewed',device||jsonb_build_object('code',new_pin));
 assert r->'account'->>'id'=member_id::text, 'new login';
 r:=pg_temp.bo_request('login','third-phone',device||jsonb_build_object('code',new_pin,'fp','third-phone'));
 assert r->>'status'='403' and not r?'account', 'reset cannot grant another first device';
 select alert_id into strict request_id from pg_temp.bo_requests where member=member_id and state='pending';
 perform pg_temp.bo_request('deny','admin-fixture',jsonb_build_object('request',request_id));
 assert pg_temp.bo_request('login','third-phone',device||jsonb_build_object('code',new_pin,'fp','third-phone'))->>'status'='403';
 assert (select current_stock=82 from pg_temp.attack_stock where account_id=member_id);
 assert exists(select from pg_temp.bo_log where kind='reset' and actor=admin_id and target=member_id and detail is null);
 assert exists(select from pg_temp.blackops_accounts where id=other_id and code_hash=extensions.crypt(other_pin,code_hash));
 r:=pg_temp.bo_request('dashboard','admin-fixture','{}');
 assert not jsonb_path_exists(r,'$.**.code') and not jsonb_path_exists(r,'$.**.code_hash');
 perform pg_temp.bo_request('disable','admin-fixture',jsonb_build_object('id',member_id));
 assert pg_temp.bo_request('reset','admin-fixture',jsonb_build_object('id',member_id))->>'status'='409';
end $checks$;
select 'member codes OK' as result;
rollback;
