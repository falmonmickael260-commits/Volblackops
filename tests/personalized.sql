begin;
set local plpgsql.check_asserts=on;
do $$
declare v uuid; adm uuid; t uuid; n bigint; r jsonb; key1 text:=gen_random_uuid()::text; key2 text:=gen_random_uuid()::text;
begin
assert not exists(select from bo_display_values group by subject,amount having count(*)>1);
assert not exists(select from bo_display_values join attack_stock on subject=account_id where amount=current_stock or amount<=0);
assert (select count(*) from bo_display_values)=(select count(*) from blackops_accounts where role='player')*((select count(*) from blackops_accounts)-1);
select id into v from blackops_accounts where role='player' and is_active limit 1;
select id into adm from blackops_accounts where role='admin' and is_active limit 1;
insert into blackops_sessions(token_hash,account_id,expires_at) values(key1,v,now()+interval '1 minute'),(key2,adm,now()+interval '1 minute');
r:=bo_display(key1);
assert jsonb_array_length(r->'players')=(select count(*) from blackops_accounts where is_active);
select subject,amount into strict t,n from bo_display_log where viewer=v and subject=adm;
assert bo_display(key1,'{}')->>'status'='403';
r:=bo_display(key2,jsonb_build_object('subject',t,'amount',n));
assert r->'matches'->0->>'viewer'=v::text and r?'matches';
end $$;
rollback;
