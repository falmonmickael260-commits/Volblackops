begin;
set local plpgsql.check_asserts=on;
do $$
declare p uuid; pin text:='9'||lpad((random()*99999999999)::bigint::text,11,'0'); f text; r jsonb; a uuid; n int:=0;
begin
insert into blackops_accounts(pseudo,code_hash) values('TEST_'||pin,extensions.crypt(pin,extensions.gen_salt('bf'))) returning id into p;
foreach f in array array['iphone1','iphone1','iphone2'] loop
r:=bo_request('login',gen_random_uuid()::text,jsonb_build_object('code',pin,'ip','test-'||p,'device','iPhone','browser','Safari','os','iOS','fp',f));
assert r->'account'->>'id'=p::text and r?'account';
end loop;
assert (select count(*) from device_sessions where account_id=p)=2;
for a in select id from blackops_accounts where role='admin' and is_active loop
n:=n+1; f:=gen_random_uuid()::text;
insert into blackops_sessions(token_hash,account_id,expires_at) values(f,a,now()+interval '1 minute');
r:=bo_request('dashboard',f,'{}');
assert (select count(*) from jsonb_array_elements(r->'alerts') x where x->>'actor'=p::text and x->>'kind'='Nouvel appareil' and x->>'unread'='true' and x?'sid')=2;
end loop;
assert n=4;
end $$;
rollback;
