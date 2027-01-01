-- Contrôle en lecture des écarts réels, puis scénarios sur des comptes temporaires.
begin;
set local role service_role;
set local plpgsql.check_asserts=on;
do $bounds$
begin
 assert not exists(
  select from public.bo_display_values v left join public.attack_stock s on s.account_id=v.subject
  where v.viewer=v.subject or v.amount is null or v.amount-coalesce(s.current_stock,0) not between 1 and 12
 );
 assert (select count(*) from public.bo_display_values)=(select count(*) from public.blackops_accounts where role='player')*((select count(*) from public.blackops_accounts)-1);
 assert not has_table_privilege('anon','public.bo_display_values','select');
 assert not has_table_privilege('authenticated','public.bo_display_values','select');
 assert not has_function_privilege('anon','public.bo_display(text,jsonb)','execute');
 assert not has_function_privilege('authenticated','public.bo_display(text,jsonb)','execute');
end $bounds$;
create temp table blackops_accounts (like public.blackops_accounts including all);
create temp table blackops_sessions (like public.blackops_sessions including all);
create temp table bo_log (like public.bo_log including all);
create temp table bo_display_log (like public.bo_display_log including all);
create temp table attack_stock (like public.attack_stock including all);
create temp table display_settings(seed bytea default extensions.gen_random_bytes(32));
insert into display_settings default values;
set local search_path=pg_temp,pg_catalog;
do $clone$
declare src text;
begin
 select pg_get_viewdef('public.bo_display_values'::regclass) into src;
 execute 'create temp view bo_display_values as '||replace(replace(src,'public.','pg_temp.'),'blackops_private.','pg_temp.');
 select prosrc into strict src from pg_proc where oid='public.bo_display(text,jsonb)'::regprocedure;
 execute format('create function pg_temp.bo_display(tok text,lookup jsonb default null) returns jsonb language plpgsql security invoker set search_path=pg_temp,pg_catalog as %L',src);
end $clone$;
do $checks$
declare v uuid; adm uuid; t uuid; n bigint; r jsonb;
begin
 insert into pg_temp.blackops_accounts(pseudo,role,code_hash) values('A_TEST','admin','fixture') returning id into adm;
 insert into pg_temp.blackops_accounts(pseudo,code_hash) values('P_TEST','fixture') returning id into v;
 insert into pg_temp.blackops_accounts(pseudo,code_hash) select 'P_'||i,'fixture' from generate_series(1,30) i;
 insert into pg_temp.blackops_accounts(pseudo,code_hash,is_active) values('INACTIVE','fixture',false);
 insert into pg_temp.attack_stock(account_id,current_stock)
  select id,case when id=v then 42 when id=adm then 100000 else 0 end from pg_temp.blackops_accounts;
 insert into pg_temp.blackops_sessions(token_hash,account_id,expires_at)
  values('member-test',v,now()+interval '1 minute'),('admin-test',adm,now()+interval '1 minute');
 assert pg_temp.bo_display('invalid')->>'status'='401';
 assert pg_temp.bo_display('admin-test')->>'status'='403';
 assert pg_temp.bo_display('member-test','{}')->>'status'='403';
 r:=pg_temp.bo_display('member-test');
 assert jsonb_array_length(r->'players')=32;
 assert (select count(*)=1 from jsonb_array_elements(r->'players') x where (x->>'is_self')::boolean and (x->>'stock')::int=42 and x->>'id'=v::text);
 assert (select count(*)=31 from jsonb_array_elements(r->'players') x join pg_temp.attack_stock s on s.account_id=(x->>'id')::uuid
   where x->>'is_self'='false' and (x->>'stock')::int-s.current_stock between 1 and 12);
 assert (select count(*) from pg_temp.bo_display_log)=31;
 assert pg_temp.bo_display('member-test')=r;
 assert not exists(select from pg_temp.bo_display_values where viewer=subject or viewer=adm);
 select subject,amount into strict t,n from pg_temp.bo_display_log where viewer=v and subject=adm;
 assert n between 100001 and 100012;
 update pg_temp.attack_stock set current_stock=0 where account_id=adm;
 update pg_temp.blackops_accounts set pseudo='RENAMED' where id=adm;
 assert (select amount=n-100000 from pg_temp.bo_display_values where subject=adm and viewer=v);
 update pg_temp.attack_stock set current_stock=5 where account_id=adm;
 assert (select amount=n-99995 from pg_temp.bo_display_values where subject=adm and viewer=v);
 r:=pg_temp.bo_display('admin-test',jsonb_build_object('subject',t,'amount',n));
 assert r->'matches'->0->>'viewer'=v::text;
end $checks$;
select 'display bounds, own stock, stable offset, log, access OK' as result;
rollback;
