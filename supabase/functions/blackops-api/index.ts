import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const db = createClient(SUPABASE_URL, SERVICE_KEY, {
  auth: { persistSession: false },
});
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-device-id",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      ...cors,
      "Cache-Control": "no-store",
      "Content-Type": "application/json",
    },
  });
const hex = (b: ArrayBuffer) =>
  [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const hash = async (s: string) =>
  hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const random = (n = 24) => {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
};
const ipOf = (req: Request) =>
  (req.headers.get("x-forwarded-for") || "unknown").split(",")[0].trim();
const uaInfo = (ua: string) => ({
  device_type: /iPhone|iPad|iPod/i.test(ua)
    ? "iPhone/iPad"
    : /Android/i.test(ua)
      ? "Android"
      : /Macintosh|Mac OS/i.test(ua)
        ? "Mac"
        : /Windows/i.test(ua)
          ? "PC Windows"
          : /Linux/i.test(ua)
            ? "Linux"
            : "Inconnu",
  operating_system: /iPhone|iPad|iPod/i.test(ua)
    ? "iOS/iPadOS"
    : /Android/i.test(ua)
      ? "Android"
      : /Mac OS/i.test(ua)
        ? "macOS"
        : /Windows/i.test(ua)
          ? "Windows"
          : /Linux/i.test(ua)
            ? "Linux"
            : "Inconnu",
  browser: /Edg\//i.test(ua)
    ? "Edge"
    : /CriOS|Chrome\//i.test(ua)
      ? "Chrome"
      : /Firefox\//i.test(ua)
        ? "Firefox"
        : /Safari\//i.test(ua)
          ? "Safari"
          : "Autre",
});
async function session(req: Request) {
  const token = (req.headers.get("authorization") || "").replace(
    /^Bearer\s+/i,
    "",
  );
  if (!token) return null;
  const tokenHash = await hash(token);
  const { data } = await db
    .from("blackops_sessions")
    .select("account_id,expires_at")
    .eq("token_hash", tokenHash)
    .maybeSingle()
    .throwOnError();
  if (!data || new Date(data.expires_at).getTime() < Date.now()) return null;
  const { data: account } = await db
    .from("blackops_accounts")
    .select("id,pseudo,role,is_primary_admin,is_active")
    .eq("id", data.account_id)
    .eq("is_active", true)
    .maybeSingle()
    .throwOnError();
  return account || null;
}
Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const url = new URL(req.url);
    const parts = url.pathname.split("/").filter(Boolean);
    const routeParts =
      parts[0] === "functions" && parts[1] === "v1"
        ? parts.slice(3)
        : parts[0] === "blackops-api"
          ? parts.slice(1)
          : parts.slice(-2);
    const path = routeParts.join("/");

    const post = req.method === "POST";
    const token = (req.headers.get("authorization") || "").replace(
      /^Bearer\s+/i,
      "",
    );
    const tok = await hash(token);
    if (post && path === "login") {
      if (!req.headers.get("x-device-id")?.trim())
        return json(
          { error: "Active le stockage du navigateur puis réessaie." },
          400,
        );
      const { code } = await req.json();
      const raw = random(32);
      const info = uaInfo(req.headers.get("user-agent") || "");
      const fp = await hash(
        (req.headers.get("x-device-id") || "unknown") +
          ":" +
          info.browser +
          ":" +
          info.operating_system,
      );
      const { data, error } = await db.rpc("bo_request", {
        op: "login",
        tok: await hash(raw),
        b: {
          code: String(code || ""),
          ip: await hash(ipOf(req)),
          fp,
          legacy:
            (req.headers.get("x-device-id") || "not-provided") +
            ":" +
            (req.headers.get("user-agent") || "unknown"),
          device: info.device_type,
          os: info.operating_system,
          browser: info.browser,
        },
      });
      if (error) throw error;
      return data.error
        ? json(data, data.status)
        : json({ ...data, token: raw });
    }
    if (
      post &&
      [
        "stock",
        "pulse",
        "dashboard",
        "read",
        "approve",
        "timeline",
        "deny",
        "revoke",
        "export",
        "create",
        "reset",
        "enable",
        "disable",
        "rename",
        "admin/members",
        "admin/members/remove",
      ].includes(path)
    ) {
      const op =
        path === "admin/members"
          ? "create"
          : path === "admin/members/remove"
            ? "disable"
            : path;
      const body = await req.json();
      // bo_request issues the unique code after verifying admin access.
      const b = op === "create"
        ? { pseudo: body?.pseudo }
        : op === "reset"
          ? { id: body?.id }
          : body;
      const { data, error } = await db.rpc("bo_request", { op, tok, b });
      if (error) throw error;
      return json(data, data.status || 200);
    }
    const account = await session(req);
    if (!account)
      return json({ error: "Session expirée. Reconnecte-toi." }, 401);
    if (req.method === "POST" && path === "logout") {
      const token = (req.headers.get("authorization") || "").replace(
        /^Bearer\s+/i,
        "",
      );
      await db
        .from("blackops_sessions")
        .update({ expires_at: new Date().toISOString() })
        .eq("token_hash", tok)
        .throwOnError();
      return json({ success: true });
    }
    if (req.method === "GET" && path === "me") return json({ account });
    if (post && path === "capture") {
      if (account.role !== "admin")
        return json({ error: "Accès refusé." }, 403);
      const { subject, amount } = await req.json();
      if (!Number.isSafeInteger(amount) || amount < 0 || !subject)
        return json({ error: "Valeur invalide." }, 400);
      const { data, error } = await db.rpc("bo_display", {
        tok,
        lookup: { subject, amount },
      });
      if (error) throw error;
      return json(data, data.status || 200);
    }
    if (req.method === "GET" && path === "players") {
      if (account.role !== "admin") {
        const { data, error } = await db.rpc("bo_display", {
          tok,
          lookup: null,
        });
        if (error) throw error;
        return json(data, data.status || 200);
      }
      const { data: people, error } = await db
        .from("blackops_accounts")
        .select("id,pseudo,role")
        .eq("is_active", true)
        .order("pseudo");
      if (error) throw error;
      const ids = (people || []).map((p) => p.id);
      const { data: counts, error: countError } = await db
        .from("attack_stock")
        .select("account_id,current_stock")
        .in("account_id", ids);
      if (countError) throw countError;
      const map = new Map(
        (counts || []).map((x) => [x.account_id, x.current_stock]),
      );
      return json({
        players: (people || []).map((p) => ({
          id: p.id,
          pseudo: p.pseudo,
          stock: p.id === account.id ? undefined : (map.get(p.id) ?? 0),
          is_self: p.id === account.id,
        })),
      });
    }
    if (req.method === "GET" && path === "history") {
      const target =
        account.role === "admin" && url.searchParams.get("account_id")
          ? url.searchParams.get("account_id")!
          : account.id;
      const { data, error } = await db
        .from("stock_events")
        .select(
          "id,previous_stock,new_stock,delta,event_type,note,created_at,account_id,changed_by",
        )
        .eq("account_id", target)
        .order("created_at", { ascending: false })
        .limit(100);
      if (error) throw error;
      return json({ events: data });
    }
    if (req.method === "GET" && path === "admin/devices") {
      if (account.role !== "admin")
        return json({ error: "Accès réservé aux administrateurs." }, 403);
      const { data, error } = await db
        .from("device_sessions")
        .select(
          "account_id,device_type,operating_system,browser,first_seen_at,last_seen_at,login_count",
        )
        .order("last_seen_at", { ascending: false })
        .limit(500);
      if (error) throw error;
      const { data: users } = await db
        .from("blackops_accounts")
        .select("id,pseudo");
      const names = new Map((users || []).map((x) => [x.id, x.pseudo]));
      return json({
        devices: (data || []).map((x) => ({
          ...x,
          pseudo: names.get(x.account_id),
        })),
      });
    }
    if (req.method === "GET" && path === "ombre") {
      if (
        account.role !== "admin" ||
        !account.is_primary_admin ||
        account.pseudo !== "LEWIS"
      )
        return json({ error: "Protocole Ombre réservé à LEWIS." }, 403);
      const { data: people, error } = await db
        .from("blackops_accounts")
        .select("id,pseudo")
        .eq("is_active", true)
        .order("pseudo");
      if (error) throw error;
      const { data: stocks } = await db
        .from("attack_stock")
        .select("account_id,current_stock")
        .throwOnError();
      const stockMap = new Map(
        (stocks || []).map((x) => [x.account_id, x.current_stock]),
      );
      const nonce = random(8);
      const signature = (
        await hash(account.id + ":" + nonce + ":" + Date.now())
      )
        .slice(0, 14)
        .toUpperCase();
      const watermark = "LEWIS · TRACE " + signature;
      await db
        .from("ombre_views")
        .insert({ viewer_id: account.id, signature, watermark })
        .throwOnError();
      return json({
        watermark,
        signature,
        players: (people || []).map((p) => ({
          pseudo: p.pseudo,
          stock: stockMap.get(p.id) || 0,
        })),
      });
    }
    if (req.method === "GET" && path === "family-total") {
      const { data: people, error: peopleError } = await db
        .from("blackops_accounts")
        .select("id")
        .eq("is_active", true);
      if (peopleError) throw peopleError;
      const ids = (people || []).map((p) => p.id);
      if (!ids.length) return json({ total: 0 });
      const { data: stocks, error: stockError } = await db
        .from("attack_stock")
        .select("current_stock")
        .in("account_id", ids);
      if (stockError) throw stockError;
      const total = (stocks || []).reduce(
        (sum, row) => sum + Number(row.current_stock || 0),
        0,
      );
      return json({ total });
    }
    if (req.method === "GET" && path === "admin/overview") {
      if (account.role !== "admin")
        return json({ error: "Accès réservé aux administrateurs." }, 403);
      const { data: people, error } = await db
        .from("blackops_accounts")
        .select("id,pseudo,role,is_active,created_at")
        .order("pseudo");
      if (error) throw error;
      const { data: stocks } = await db
        .from("attack_stock")
        .select("account_id,current_stock,updated_at")
        .throwOnError();
      const map = new Map((stocks || []).map((x) => [x.account_id, x]));
      return json({
        players: (people || []).map((p) => ({
          ...p,
          ...(map.get(p.id) || {}),
        })),
      });
    }
    return json({ error: "Route inconnue." }, 404);
  } catch (e) {
    return json({ error: "Erreur serveur. Réessaie." }, 500);
  }
});
