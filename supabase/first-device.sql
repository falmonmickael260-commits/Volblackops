-- Après stock-status.sql. Reconnaître la première connexion uniquement une fois
-- le code vérifié, sous le verrou transactionnel déjà pris pour le compte.
create or replace function public.bo_request(op text, tok text, b jsonb) returns jsonb
language plpgsql security invoker set search_path=public,pg_temp as $$
declare
 req bo_requests; recent bigint[]; roster jsonb;
 a blackops_accounts; m blackops_accounts; s blackops_sessions;
 t uuid; d bigint; k bigint; n int; old_stock int; label text; pin text; entropy bytea;
 fresh boolean; since timestamptz:=now()-interval '15 minutes';
 online timestamptz:=now()-interval '90 seconds';
 today timestamptz:=date_trunc('day',now(),'Europe/Paris');
begin
 if op='login' then
  if b->>'ip' is null then raise exception 'Missing attempt key'; end if;
  perform pg_advisory_xact_lock(hashtext(b->>'ip'));
  select count(*) into n from blackops_login_attempts where ip_hash=b->>'ip' and attempted_at>=since and succeeded is not true;
  if n>=5 then return '{"status":429,"error":"Réessaie dans 15 minutes."}'; end if;
  if b->>'code' ~ '^([0-9]{4}|[0-9]{12})$' then
   select * into a from blackops_accounts where is_active and code_hash=extensions.crypt(b->>'code',code_hash) limit 1 for share;
  end if;
  insert into blackops_login_attempts(ip_hash,succeeded) values(b->>'ip',a.id is not null);
  if a.id is null then
   if n=4 then insert into bo_log(kind,alert) values('5 échecs en 15 minutes',true); end if;
   return '{"status":401,"error":"Code incorrect."}';
  end if;
  perform pg_advisory_xact_lock(21,hashtext(a.id::text));
  label:=concat_ws(' · ',b->>'device',b->>'browser');
  select id into d from device_sessions where account_id=a.id and device_fingerprint_hash in (b->>'fp',encode(extensions.digest(a.id::text||':'||(b->>'legacy'),'sha256'),'hex')) order by last_seen_at desc limit 1;
  fresh:=d is null;
  if fresh and a.role<>'admin' then
   select * into req from bo_requests where member=a.id and fingerprint=b->>'fp'
    order by alert_id desc limit 1 for update;
   if req.state='approved' and req.decided>now()-interval '24 hours' then
    update bo_requests set state='used' where alert_id=req.alert_id;
   elsif req.state='denied' and req.decided>now()-interval '30 minutes' then
    return '{"status":403,"error":"Appareil refusé. Contacte un administrateur."}';
   elsif not exists(select from device_sessions where account_id=a.id)
     and not exists(select from blackops_sessions where account_id=a.id)
     and not exists(select from bo_log where actor=a.id and kind in ('Connexion','Nouvel appareil')) then
    -- Une éventuelle attente antérieure pour cet appareil devient sans objet.
    update bo_requests set state='expired' where alert_id=req.alert_id and state in ('pending','approved');
    label:=concat_ws(' · ',label,'Première connexion');
   else
    if req.state is null or req.state<>'pending' or req.requested<=now()-interval '24 hours' then
     update bo_requests set state='expired' where alert_id=req.alert_id and state in ('pending','approved');
     insert into bo_log(kind,actor,detail,alert) values('Appareil en attente',a.id,label,true) returning id into k;
     insert into bo_requests(alert_id,member,fingerprint) values(k,a.id,b->>'fp');
    else k:=req.alert_id; end if;
    return jsonb_build_object('status',403,'error','Accès en attente · demande n° '||k||'. Confirme ce numéro auprès d’un administrateur puis reconnecte-toi après validation.');
   end if;
  end if;
  if fresh then
   insert into device_sessions(account_id,device_fingerprint_hash,device_type,operating_system,browser)
    values(a.id,b->>'fp',b->>'device',b->>'os',b->>'browser') returning id into d;
  else update device_sessions set last_seen_at=now(),login_count=login_count+1 where id=d; end if;
  insert into blackops_sessions(token_hash,account_id,expires_at,seen,device)
   values(tok,a.id,now()+interval '7 days',now(),d) returning * into s;
  insert into bo_log(kind,actor,detail,sid,alert) values(case when fresh then 'Nouvel appareil' else 'Connexion' end,a.id,label,s.sid,fresh);
  if exists(select from blackops_sessions where account_id=a.id and sid<>s.sid and seen>online and expires_at>now()) then
   insert into bo_log(kind,actor,detail,sid,alert) values('Sessions simultanées',a.id,label,s.sid,true);
  end if;
  select array_agg(device order by id desc) into recent from (
   select l.id,h.device from bo_log l join blackops_sessions h on h.sid=l.sid
   where l.actor=a.id and l.kind in ('Connexion','Nouvel appareil') and l.at>since
   order by l.id desc limit 4) history;
  if recent[1]=recent[3] and recent[2]=recent[4] and recent[1]<>recent[2]
   and not exists(select from bo_log where actor=a.id and kind='Alternance rapide' and at>since) then
   insert into bo_log(kind,actor,detail,sid,alert) values('Alternance rapide',a.id,'4 connexions alternées entre deux navigateurs en 15 minutes',s.sid,true);
  end if;
  return jsonb_build_object('account',jsonb_build_object('id',a.id,'role',a.role,'pseudo',a.pseudo,'is_primary_admin',a.is_primary_admin));
 end if;
 select * into s from blackops_sessions where token_hash=tok and expires_at>now();
 select * into a from blackops_accounts where id=s.account_id and is_active;
 if a.id is null then return '{"status":401,"error":"Session terminée."}'; end if;
 if op='pulse' then
  update blackops_sessions set seen=now() where sid=s.sid;
  return jsonb_build_object('unread',case when a.role='admin' then (select count(*) from bo_log where alert and not a.id=any(readers)) end);
 end if;
 if op='stock' then
  t:=coalesce((b->>'account_id')::uuid,a.id);
  n:=(b->>'stock')::int;
  label:=left(trim(b->>'note'),250);
  if n is null or n not between 0 and 100000 or (t<>a.id and (a.role<>'admin' or coalesce(length(label),0)<3)) then
   return '{"status":403,"error":"Stock ou justification invalide."}'; end if;
  perform pg_advisory_xact_lock(42);
  select current_stock into old_stock from attack_stock join blackops_accounts on account_id=id where id=t and is_active for update;
  if not found or (b?'expected' and old_stock is distinct from (b->>'expected')::int) then
   return '{"status":409,"error":"Stock modifié. Actualise avant de confirmer."}'; end if;
  if old_stock=n then
   -- Un seul événement pour la première confirmation à zéro, même en cas
   -- de double envoi. Une correction par un admin ne vaut pas confirmation.
   if n=0 and t=a.id and not coalesce((
    select event_type='player_declaration' and changed_by=t and new_stock=0
    from stock_events where account_id=t order by created_at desc,id desc limit 1
   ),false) then
    insert into stock_events(account_id,changed_by,previous_stock,new_stock,delta,event_type,note)
     values(t,a.id,0,0,0,'player_declaration','Aucun vol déclaré');
   end if;
   return '{}';
  end if;
  perform blackops_set_stock(t,n,a.id,case when t=a.id then 'player_declaration' else 'admin_adjustment' end,label);
  insert into bo_log(kind,actor,target,detail,reserve) select 'Stock',a.id,t,concat(old_stock,' → ',n,' ',label),sum(current_stock) from attack_stock join blackops_accounts on account_id=id where is_active;
  return '{}';
 end if;
 if a.role<>'admin' then return '{"status":403,"error":"Accès refusé."}'; end if;
 if op='timeline' then
  t:=(b->>'id')::uuid;
  return jsonb_build_object('items',(
   select jsonb_agg(x order by at desc,seq desc) from (
    select l.at,l.id as seq,l.kind,l.actor,l.target,l.detail,l.sid,h.device
    from bo_log l left join blackops_sessions h on h.sid=l.sid
    where (l.actor=t or l.target=t) and l.kind<>'Stock'
    union all
    select e.created_at,e.id,'Stock',e.changed_by,e.account_id,
     concat(e.previous_stock,' → ',e.new_stock,' vols · ',e.note),null,null
    from stock_events e where e.changed_by=t or e.account_id=t
    union all
    select h.created_at,0,'Connexion antérieure',h.account_id,null,null,h.sid,h.device
    from blackops_sessions h where h.account_id=t and h.device is null
   ) x));
 end if;
 if op in ('approve','deny') then
  update bo_requests set state=case when op='approve' then 'approved' else 'denied' end,
   decided=now(),reviewer=a.id where alert_id=(b->>'request')::bigint and state='pending'
   and requested>now()-interval '24 hours' returning * into req;
  if not found then return '{"status":409,"error":"Demande expirée ou déjà traitée."}'; end if;
  update bo_log set kind=case when op='approve' then 'Appareil autorisé' else 'Appareil refusé' end,
   readers=array_append(array_remove(readers,a.id),a.id) where id=req.alert_id;
  insert into bo_log(kind,actor,target,detail) values(case when op='approve' then 'Autorisation' else 'Refus' end,a.id,req.member,'Demande n° '||req.alert_id);
  return '{}';
 end if;
 -- Après la vérification du rôle admin. Les membres gardent leurs vues personnalisées.
 if op in ('dashboard','reserves') then
  select coalesce(jsonb_agg(jsonb_build_object(
   'id',u.id,'pseudo',u.pseudo,'role',u.role,'is_active',u.is_active,
   'current_stock',coalesce(st.current_stock,0),
   'last_event',case when last_change.new_stock=st.current_stock then last_change.event_type end,
   'has_login',exists(select from blackops_sessions h where h.account_id=u.id)
            or exists(select from device_sessions ds where ds.account_id=u.id)
  ) order by case when op='dashboard' then st.current_stock end desc nulls last,u.pseudo,u.id),'[]'::jsonb)
  into roster from blackops_accounts u
  left join attack_stock st on st.account_id=u.id
  left join lateral (
   select event_type,new_stock from stock_events e where e.account_id=u.id
   order by e.created_at desc,e.id desc limit 1
  ) last_change on true
  where op='dashboard' or u.is_active;
  if op='reserves' then return jsonb_build_object('players',roster); end if;
  return jsonb_build_object(
   'sessions',(select jsonb_agg(jsonb_build_object('sid',sid,'account_id',account_id,'device',device,'seen',seen,'created_at',created_at,'online',seen>online,'self',sid=s.sid)) from blackops_sessions where expires_at>now()),
   'devices',(select jsonb_agg(to_jsonb(x)-'device_fingerprint_hash' order by last_seen_at desc) from device_sessions x),
   'today',(select count(*) from bo_log where at>=today and kind in ('Connexion','Nouvel appareil')),
   'newCount',(select count(*) from bo_log where at>=today and kind='Nouvel appareil'),
   'alerts',(select jsonb_agg((to_jsonb(x)-'readers')||jsonb_build_object('unread',not a.id=any(readers),'reviewer',r.reviewer,'decision',case when r.state='pending' and r.requested<=now()-interval '24 hours' or r.state='approved' and r.decided<=now()-interval '24 hours' then 'expired' else r.state end) order by (r.state='pending' and r.requested>now()-interval '24 hours') desc nulls last,x.id desc) from bo_log x left join bo_requests r on r.alert_id=x.id where alert),
   'audit',(select jsonb_agg(x order by at desc) from (select at,kind,actor,target,detail,reserve from bo_log where not alert and kind<>'Connexion' order by id desc limit 200)x),
   'events',(select jsonb_agg(x order by created_at desc) from stock_events x),
   'players',roster);
 end if;
 if op='read' then
  update bo_log set readers=array_append(readers,a.id) where alert and not a.id=any(readers) and id=any(array(select jsonb_array_elements_text(b->'ids')::bigint));
  return '{}';
 end if;
 if op='revoke' then
  update blackops_sessions set expires_at=now() where sid=(b->>'sid')::uuid and expires_at>now() returning account_id into t;
  if not found then return '{"status":409,"error":"Session déjà terminée."}'; end if;
 elsif op in ('create','rename','disable','enable','reset') then
  perform pg_advisory_xact_lock(42);
  if op<>'create' then
   select * into m from blackops_accounts where id=(b->>'id')::uuid for update;
   if not found or m.role<>'player' or m.is_primary_admin then return '{"status":403,"error":"Compte protégé."}'; end if;
   t:=m.id;
  end if;
  if op in ('rename','create') then
   label:=upper(trim(b->>'pseudo'));
   if label is null or label !~ '^[A-Z0-9_]{2,24}$' or exists(select from blackops_accounts where upper(pseudo)=label) then
    return '{"status":409,"error":"Pseudo indisponible ou invalide."}'; end if;
  end if;
  if op in ('reset','create') then
   if op='reset' and not m.is_active then
    return '{"status":409,"error":"Réactive ce membre avant de changer son code."}';
   end if;
   -- Génération sous le même verrou que la création et la réactivation.
   -- Ignorer tout code fourni par le client. Les anciens codes à 12 chiffres
   -- restent acceptés uniquement à la connexion, jusqu'au remplacement.
   for attempt in 1..16 loop
    entropy:=extensions.gen_random_bytes(2);
    n:=get_byte(entropy,0)*256 + get_byte(entropy,1);
    continue when n>=60000; -- six tirages possibles par code, sans biais
    pin:=lpad((n%10000)::text,4,'0');
    -- Inclure les comptes désactivés et le code actuel de la cible.
    exit when not exists (
     select from blackops_accounts where code_hash=extensions.crypt(pin,code_hash)
    );
    pin:=null;
   end loop;
   if pin is null then
    return '{"status":409,"error":"Aucun code disponible pour le moment. Réessaie."}';
   end if;
  end if;
  case op
   when 'create' then
    insert into blackops_accounts(pseudo,code_hash) values(label,extensions.crypt(pin,extensions.gen_salt('bf',6))) returning id into t;
    insert into attack_stock(account_id) values(t);
    insert into fake_stock_views(viewer_id,subject_id,displayed_stock)
     select t,id,0 from blackops_accounts where id<>t union all select id,t,0 from blackops_accounts where id<>t;
   when 'reset' then update blackops_accounts set code_hash=extensions.crypt(pin,extensions.gen_salt('bf',6)) where id=t;
   when 'rename' then update blackops_accounts set pseudo=label where id=t; label:=m.pseudo||' → '||label;
   else update blackops_accounts set is_active=(op='enable') where id=t;
  end case;
  if op in ('disable','reset') then update bo_requests set state='expired' where member=t and state in ('pending','approved'); update blackops_sessions set expires_at=now() where account_id=t and expires_at>now(); end if;
 elsif op<>'export' then return '{"status":404,"error":"Action inconnue."}';
 end if;
 insert into bo_log(kind,actor,target,detail,reserve) select op,a.id,t,label,sum(current_stock) from attack_stock join blackops_accounts on account_id=id where is_active;
 return jsonb_strip_nulls(jsonb_build_object('id',t,'code',pin));
end $$;
revoke execute on function public.bo_request(text,text,jsonb) from public,anon,authenticated;
grant execute on function public.bo_request(text,text,jsonb) to service_role;
