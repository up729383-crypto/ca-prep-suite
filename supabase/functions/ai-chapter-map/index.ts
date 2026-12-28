// Supabase Edge Function: automatic AI chapter mapping for CA Prep Suite.
// DORMANT: the current frontend does not call this function.
// Before future reactivation, verify the Gemini model ID and review the previous
// WORKER_RESOURCE_LIMIT (546) failure; this source has not been re-tested.
// Deploy: supabase functions deploy ai-chapter-map
// Secret: supabase secrets set GEMINI_API_KEY=...
import { serve } from "https://deno.land/std@0.224.0/http/server.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SUPABASE_ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY")!;
const GEMINI_API_KEY = Deno.env.get("GEMINI_API_KEY")!;
const MODEL = "gemini-3.8-flash";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};

function reply(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders });
}

serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return reply({ error: "Method not allowed" }, 405);
  if (!GEMINI_API_KEY) return reply({ error: "Server setup incomplete: GEMINI_API_KEY secret missing." }, 503);

  const auth = req.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return reply({ error: "Admin login required." }, 401);

  // Verify the caller's Supabase session and admin role. Never trust client-supplied role data.
  const userRes = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
    headers: { apikey: SUPABASE_ANON_KEY, Authorization: auth },
  });
  if (!userRes.ok) return reply({ error: "Session invalid or expired. Please login again." }, 401);
  const user = await userRes.json();
  if (user?.app_metadata?.role !== "admin") return reply({ error: "Admin access required." }, 403);

  let body: { subject?: string; chapters?: string[]; questions?: { ref: string; question: string }[] };
  try { body = await req.json(); } catch { return reply({ error: "Invalid JSON body." }, 400); }

  const subject = String(body.subject || "").slice(0, 120);
  const chapters = Array.isArray(body.chapters) ? body.chapters.filter((x) => typeof x === "string").slice(0, 80) : [];
  const questions = Array.isArray(body.questions) ? body.questions.slice(0, 18) : [];
  if (!subject || !chapters.length || !questions.length) return reply({ error: "Subject, chapters and questions are required." }, 400);
  if (questions.some((q) => !q || typeof q.ref !== "string" || typeof q.question !== "string" || q.question.length > 16000)) {
    return reply({ error: "Invalid question payload or question too long." }, 400);
  }

  const prompt = [
    "You classify CA Intermediate exam questions into the supplied syllabus chapters.",
    "Use only exact chapter names from the allowed list. Do not invent chapter names.",
    "Classify each question independently, including OR alternatives independently.",
    "Return every supplied ref exactly once. If uncertain, return primaryChapter:null and chapters:[]; never guess.",
    "primaryChapter must be one of chapters. chapters may contain multiple relevant chapter names.",
    `Subject: ${subject}`,
    "Allowed chapters:",
    ...chapters.map((c, i) => `${i + 1}. ${c}`),
    "Questions:",
    JSON.stringify(questions),
  ].join("\n");

  const aiRes = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:generateContent?key=${GEMINI_API_KEY}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      contents: [{ role: "user", parts: [{ text: prompt }] }],
      generationConfig: {
        temperature: 0.1,
        responseMimeType: "application/json",
        responseSchema: {
          type: "OBJECT",
          properties: {
            mappings: {
              type: "ARRAY",
              items: {
                type: "OBJECT",
                properties: {
                  ref: { type: "STRING" },
                  primaryChapter: { type: "STRING", nullable: true },
                  chapters: { type: "ARRAY", items: { type: "STRING" } },
                },
                required: ["ref", "primaryChapter", "chapters"],
              },
            },
          },
          required: ["mappings"],
        },
      },
    }),
  });

  const aiData = await aiRes.json().catch(() => ({}));
  if (!aiRes.ok) {
    const message = aiData?.error?.message || "Gemini API request failed.";
    return reply({ error: message }, aiRes.status === 429 ? 429 : 502);
  }

  const text = aiData?.candidates?.[0]?.content?.parts?.map((p: { text?: string }) => p.text || "").join("") || "";
  let parsed: { mappings?: { ref: string; primaryChapter: string | null; chapters: string[] }[] };
  try { parsed = JSON.parse(text); } catch { return reply({ error: "AI returned invalid JSON. Please retry." }, 502); }

  const allowed = new Set(chapters);
  const requested = new Set(questions.map((q) => q.ref));
  const mappings = (Array.isArray(parsed.mappings) ? parsed.mappings : [])
    .filter((m) => m && requested.has(m.ref))
    .map((m) => {
      const validChapters = Array.isArray(m.chapters) ? [...new Set(m.chapters.filter((c) => allowed.has(c)))] : [];
      const primaryChapter = m.primaryChapter && allowed.has(m.primaryChapter) ? m.primaryChapter : (validChapters[0] || null);
      return { ref: m.ref, primaryChapter, chapters: primaryChapter ? [...new Set([primaryChapter, ...validChapters])] : [] };
    });
  return reply({ mappings, model: MODEL });
});
