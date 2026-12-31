-- Journal des chiffres effectivement fournis par l'API, distinct des stocks.
create table public.bo_display_log (
 viewer uuid not null, subject uuid not null, amount bigint not null,
 first_at timestamptz not null default now(), last_at timestamptz not null default now(),
 primary key(viewer,subject,amount)
);
alter table public.bo_display_log enable row level security;
revoke all on public.bo_display_log from public,anon,authenticated;
create index bo_display_find on public.bo_display_log(subject,amount);
-- Le classement stable départage les égalités, même sans compteur préexistant.
create view public.bo_display_values with (security_invoker=true) as
with base as (
 select a.id viewer,b.id subject,s.current_stock actual,
 coalesce(nullif(f.displayed_stock,0),100+abs(hashtext(a.id::text||b.id::text)::bigint)%900) seed
 from public.blackops_accounts a cross join public.blackops_accounts b
 left join public.fake_stock_views f on f.viewer_id=a.id and f.subject_id=b.id
 left join public.attack_stock s on s.account_id=b.id
 where a.role='player' and a.id<>b.id
), ranked as (
 select *,row_number() over(partition by subject order by seed,viewer) pos from base
), allocated as (
 select *,pos+max(seed-pos) over(partition by subject order by pos rows unbounded preceding) val from ranked
)
select viewer,subject,val+case when val>=actual then 1 else 0 end amount from allocated;
revoke all on public.bo_display_values from public,anon,authenticated;
create function public.bo_display(tok text, lookup jsonb default null) returns jsonb
language plpgsql set search_path=public,pg_temp as $$
declare a blackops_accounts; result jsonb;
begin
 select u.* into a from blackops_accounts u join blackops_sessions h on h.account_id=u.id
 where h.token_hash=tok and h.expires_at>now() and u.is_active;
 if not found then return '{"status":401,"error":"Session terminée."}'; end if;
 if lookup is not null then
  if a.role<>'admin' then return '{"status":403,"error":"Accès refusé."}'; end if;
  select jsonb_agg(jsonb_build_object('viewer',viewer,'first',first_at,'last',last_at) order by last_at desc)
   into result from bo_display_log where subject=(lookup->>'subject')::uuid and amount=(lookup->>'amount')::bigint;
  insert into bo_log(kind,actor,target,detail) values('Recherche de capture',a.id,(lookup->>'subject')::uuid,'Valeur '||(lookup->>'amount'));
  return jsonb_build_object('matches',coalesce(result,'[]'));
 end if;
 if a.role<>'player' then return '{"status":403,"error":"Accès refusé."}'; end if;
 with rows_sent as materialized (select v.viewer,v.subject,v.amount from bo_display_values v join blackops_accounts u on u.id=v.subject where v.viewer=a.id and u.is_active), logged as (
  insert into bo_display_log(viewer,subject,amount)
  select viewer,subject,amount from rows_sent order by subject
  on conflict(viewer,subject,amount) do update set last_at=greatest(bo_display_log.last_at,excluded.last_at)
  where bo_display_log.last_at < now()-interval '10 minutes'
 )
 select jsonb_agg(jsonb_build_object('id',u.id,'pseudo',u.pseudo,'stock',r.amount,'is_self',u.id=a.id) order by u.pseudo)
 into result from blackops_accounts u left join rows_sent r on u.id=r.subject where u.is_active;
 return jsonb_build_object('players',result);
end $$;
revoke all on function public.bo_display(text,jsonb) from public,anon,authenticated;
grant execute on function public.bo_display(text,jsonb) to service_role;
