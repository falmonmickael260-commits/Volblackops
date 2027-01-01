begin;
set local plpgsql.check_asserts=on;
do $$
declare p uuid; pin text:='9'||lpad((random()*99999999999)::bigint::text,11,'0');
f text; r jsonb; a uuid; n int:=0; k bigint; admin_token text; member_token text;
args jsonb:=jsonb_build_object('code',pin,'ip','test-'||pin,'device','iPhone','browser','Safari','os','iOS');
begin
insert into blackops_accounts(pseudo,code_hash) values('TEST_'||pin,extensions.crypt(pin,extensions.gen_salt('bf'))) returning id into p;
r:=bo_request('login',gen_random_uuid()::text,args||'{"fp":"phone1"}');
assert r->'account'->>'id'=p::text;
assert not exists(select from bo_requests where member=p);
for i in 1..2 loop
r:=bo_request('login',gen_random_uuid()::text,args||'{"fp":"phone2"}');
assert r->>'status'='403' and not r?'account';
end loop;
assert (select count(*)=1 from blackops_sessions where account_id=p);
select alert_id into strict k from bo_requests where member=p;
for a in select id from blackops_accounts where role='admin' and is_active loop
n:=n+1; admin_token:=gen_random_uuid()::text;
insert into blackops_sessions(token_hash,account_id,expires_at) values(admin_token,a,now()+interval '1 minute');
r:=bo_request('dashboard',admin_token,'{}');
assert exists(select from jsonb_array_elements(r->'alerts') x where x->>'actor'=p::text and x->>'decision'='pending' and x->>'unread'='true');
end loop;
assert n=4;
assert bo_request('disable',admin_token,jsonb_build_object('id',a))->>'status'='403';
assert bo_request('approve',admin_token,jsonb_build_object('request',k))='{}'::jsonb;
assert bo_request('deny',admin_token,jsonb_build_object('request',k))->>'status'='409';
foreach f in array array['phone1','phone2','phone1','phone2'] loop
member_token:=gen_random_uuid()::text;
r:=bo_request('login',member_token,args||jsonb_build_object('fp',f));
if r?'error' then
assert f='phone2';
select alert_id into strict k from bo_requests where member=p and state='pending';
perform bo_request('approve',admin_token,jsonb_build_object('request',k));
r:=bo_request('login',member_token,args||jsonb_build_object('fp',f));
end if;
assert r?'account' and r->'account'->>'id'=p::text;
end loop;
assert exists(select from bo_log where actor=p and kind='Alternance rapide');
assert exists(select from bo_log where actor=p and kind='Sessions simultanées');
perform bo_request('login','testdenied',args||'{"fp":"phone3"}');
select alert_id into strict k from bo_requests where member=p and state='pending';
assert bo_request('approve',member_token,jsonb_build_object('request',k))->>'status'='403';
perform bo_request('deny',admin_token,jsonb_build_object('request',k));
assert bo_request('login','testdenied',args||'{"fp":"phone3"}')->>'status'='403';
assert bo_request('timeline',member_token,jsonb_build_object('id',p))->>'status'='403';
perform bo_request('disable',admin_token,jsonb_build_object('id',p));
assert bo_request('pulse',member_token,'{}')->>'status'='401';
r:=bo_request('timeline',admin_token,jsonb_build_object('id',p));
assert exists(select from jsonb_array_elements(r->'items') x where x->>'kind'='Fin de session');
assert exists(select from jsonb_array_elements(r->'items') x where x->>'kind'='Nouvel appareil');
assert exists(select from jsonb_array_elements(r->'items') x where x->>'kind'='Refus');
perform bo_request('enable',admin_token,jsonb_build_object('id',p));
update blackops_accounts set role='admin' where id=p;
assert bo_request('login','testadmin',args||'{"fp":"phone4"}')?'account';
end $$;
rollback;
