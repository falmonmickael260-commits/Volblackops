import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
const db = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
};
const out = (x: unknown, s = 200) =>
  new Response(JSON.stringify(x), {
    status: s,
    headers: {
      ...cors,
      "Cache-Control": "no-store",
      "Content-Type": "application/json",
    },
  });
const hash = async (s: string) =>
  [
    ...new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)),
    ),
  ]
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
Deno.serve(async (r) => {
  if (r.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const token = (r.headers.get("authorization") || "").replace(
      /^Bearer\s+/i,
      "",
    );
    if (!token) return out({ error: "Session requise" }, 401);
    const { data: session } = await db
      .from("blackops_sessions")
      .select("account_id,expires_at")
      .eq("token_hash", await hash(token))
      .maybeSingle()
      .throwOnError();
    if (!session || new Date(session.expires_at) < new Date())
      return out({ error: "Session expirée" }, 401);
    const { data: a } = await db
      .from("blackops_accounts")
      .select("id,pseudo,role,is_primary_admin")
      .eq("id", session.account_id)
      .eq("is_active", true)
      .maybeSingle()
      .throwOnError();
    if (!a) return out({ error: "Session terminée" }, 401);
    const path = new URL(r.url).pathname.split("/").pop();
    if (r.method === "GET" && path === "my-stock") {
      const { data, error } = await db
        .from("attack_stock")
        .select("current_stock,updated_at")
        .eq("account_id", a.id)
        .single();
      if (error) throw error;
      return out({ stock: data.current_stock, updated_at: data.updated_at });
    }
    if (r.method === "POST" && path === "stock") {
      const b = await r.json();
      const n = Number(b.stock);
      if (!Number.isInteger(n) || n < 0 || n > 100000)
        return out({ error: "Stock invalide" }, 400);
      const { data, error } = await db.rpc("bo_request", {
        op: "stock",
        tok: await hash(token),
        b: { stock: n, note: b.note },
      });
      if (error) throw error;
      return out(data, data.status || 200);
    }
    return out({ error: "Route inconnue" }, 404);
  } catch (e) {
    return out({ error: "Erreur serveur" }, 500);
  }
});
