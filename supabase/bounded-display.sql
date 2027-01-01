-- Après personalized.sql. La clé reste privée et indépendante des codes des comptes.
create schema if not exists blackops_private;
revoke all on schema blackops_private from public, anon, authenticated;
grant usage on schema blackops_private to service_role;
create table if not exists blackops_private.display_settings (
 singleton boolean primary key default true check (singleton),
 seed bytea not null default extensions.gen_random_bytes(32)
);
alter table blackops_private.display_settings enable row level security;
revoke all on blackops_private.display_settings from public, anon, authenticated, service_role;
grant select on blackops_private.display_settings to service_role;
insert into blackops_private.display_settings(singleton) values(true) on conflict do nothing;

-- Le décalage ne dépend que du couple lecteur/joueur. Le stock, les changements
-- de pseudo, les nouvelles inscriptions et les actualisations ne le modifient pas.
create or replace view public.bo_display_values with (security_invoker=true) as
 select a.id as viewer, b.id as subject,
   coalesce(s.current_stock,0)::bigint + 1 +
   get_byte(extensions.hmac(uuid_send(a.id)||uuid_send(b.id),k.seed,'sha256'),0) % 12 as amount
 from public.blackops_accounts a cross join public.blackops_accounts b
 cross join blackops_private.display_settings k
 left join public.attack_stock s on s.account_id=b.id
 where a.role='player' and a.id<>b.id;
revoke all on public.bo_display_values from public,anon,authenticated;
grant select on public.bo_display_values to service_role;

-- Renvoyer le stock personnel et les autres compteurs dans le même instantané.
-- Seuls les montants présentés pour les autres joueurs alimentent la recherche.
create or replace function public.bo_display(tok text, lookup jsonb default null) returns jsonb
language plpgsql security invoker set search_path=public,pg_temp as $$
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
 select jsonb_agg(jsonb_build_object('id',u.id,'pseudo',u.pseudo,
   'stock',case when u.id=a.id then coalesce(own.current_stock,0) else r.amount end,
   'is_self',u.id=a.id) order by u.pseudo,u.id)
 into result from blackops_accounts u
 left join rows_sent r on u.id=r.subject
 left join attack_stock own on own.account_id=u.id and u.id=a.id
 where u.is_active;
 return jsonb_build_object('players',result);
end $$;
revoke all on function public.bo_display(text,jsonb) from public,anon,authenticated;
grant execute on function public.bo_display(text,jsonb) to service_role;
