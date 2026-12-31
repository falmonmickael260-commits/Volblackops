begin;
do $$
declare
 a uuid; p uuid; r jsonb; sid1 uuid; before_total bigint; num int:=0;
begin
 insert into blackops_accounts(pseudo,role,code_hash) values ('BO_TEST_ADMIN','admin',extensions.crypt('850154956871',extensions.gen_salt('bf')));
 assert bo_request('login','fixture-admin','{"code":"850154956871","ip":"testadmin","fp":"test","device":"PC","os":"Linux","browser":"Firefox"}')->'account'->>'role'='admin';
 update blackops_accounts set is_active=false where pseudo='BO_TEST_ADMIN';
 select sum(current_stock) into before_total from attack_stock join blackops_accounts on account_id=id where is_active;
 for a in select id from blackops_accounts where role='admin' and is_active loop
 insert into blackops_sessions(token_hash,account_id,expires_at) values('test-'||a,a,now()+interval '1 hour');
 end loop;
 r:=bo_request('create','test-'||a,'{"pseudo":"TEST_BO_98","pin":"902341568723"}');
 p:=(r->>'id')::uuid; assert p is not null;
 perform bo_request('rename','test-'||a,jsonb_build_object('id',p,'pseudo','TEST_BO_99'));
 assert exists(select from blackops_accounts where pseudo='TEST_BO_99' and id=p);
 perform bo_request('login','pending','{"code":"902341568723","ip":"test","fp":"test","device":"PC","os":"Linux","browser":"Firefox"}');
 perform bo_request('approve','test-'||a,jsonb_build_object('request',(select alert_id from bo_requests where member=p)));
 for i in 1..2 loop
 r:=bo_request('login','fixture'||i,'{"code":"902341568723","ip":"test","fp":"test","device":"PC","os":"Linux","browser":"Firefox"}');
 assert r->'account'->>'id'=p::text and r?'account';
 end loop;
 assert bo_request('dashboard','fixture1','{}')->>'status'='403';
 select sid into sid1 from blackops_sessions where token_hash='fixture1';
 for a in select id from blackops_accounts where role='admin' and is_active loop
 num:=num+1;
 r:=bo_request('dashboard','test-'||a,'{}');
 assert (select count(*) from jsonb_array_elements(r->'alerts') x where x->>'actor'=p::text)=3;
 assert exists(select from jsonb_array_elements(r->'alerts') x where x->>'actor'=p::text and (x->>'unread')::boolean);
 perform bo_request('read','test-'||a,jsonb_build_object('ids',jsonb_build_array(r->'alerts'->0->'id')));
 end loop;
 assert num=4;
 perform bo_request('revoke','test-'||a,jsonb_build_object('sid',sid1));
 assert bo_request('pulse','fixture1','{}')->>'status'='401';
 perform bo_request('login','pending','{"code":"902341568723","ip":"test","fp":"test","device":"PC","os":"Linux","browser":"Firefox"}');
 perform bo_request('approve','test-'||a,jsonb_build_object('request',(select alert_id from bo_requests where member=p)));
 for i in 1..2 loop perform bo_request('stock','fixture2','{"stock":13}'); end loop;
 assert (select count(*) from stock_events where account_id=p)=1;
 assert bo_request('stock','fixture2','{"stock":18,"expected":0}')->>'status'='409';
 assert bo_request('stock','test-'||a,jsonb_build_object('account_id',p,'stock',12))->>'status'='403';
 assert (select sum(current_stock) from attack_stock join blackops_accounts on account_id=id where is_active)=before_total+13;
 perform bo_request('reset','test-'||a,jsonb_build_object('id',p,'pin','879165123762'));
 assert bo_request('pulse','fixture2','{}')->>'status'='401';
 assert bo_request('login','fixture3','{"code":"879165123762","ip":"test","fp":"test","device":"PC","os":"Linux","browser":"Firefox"}')?'account';
 perform bo_request('disable','test-'||a,jsonb_build_object('id',p));
 assert not (select is_active from blackops_accounts where id=p);
 perform bo_request('enable','test-'||a,jsonb_build_object('id',p));
 assert (select is_active from blackops_accounts where id=p);
 for i in 1..5 loop perform bo_request('login','invalid','{"code":"x","ip":"invalid-test"}'); end loop;
 assert bo_request('login','invalid','{"code":"x","ip":"invalid-test"}')->>'status'='429';
end $$;
rollback;
