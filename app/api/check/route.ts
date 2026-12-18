import { NextRequest } from "next/server";
import { checkMany, CheckMethod } from "@/lib/avail";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 300;

// Streams newline-delimited JSON (NDJSON) check results as they complete.
export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => ({}));
  const domains: string[] = Array.isArray(body.domains)
    ? body.domains.map((d: string) => String(d).trim().toLowerCase()).filter(Boolean)
    : [];
  const method: CheckMethod =
    body.method === "rdap" ? "rdap" : body.method === "dns" ? "dns" : "hybrid";
  const defaultConc = method === "rdap" ? 8 : method === "hybrid" ? 16 : 24;
  const concurrency = Number(body.concurrency) > 0 ? Number(body.concurrency) : defaultConc;

  if (!domains.length) return new Response("no domains", { status: 400 });

  const unique = Array.from(new Set(domains)).slice(0, 10000);
  const encoder = new TextEncoder();

  const stream = new ReadableStream({
    async start(controller) {
      try {
        controller.enqueue(encoder.encode(JSON.stringify({ type: "start", total: unique.length }) + "\n"));
        for await (const r of checkMany(unique, method, concurrency, req.signal)) {
          controller.enqueue(encoder.encode(JSON.stringify({ type: "result", ...r }) + "\n"));
        }
        controller.enqueue(encoder.encode(JSON.stringify({ type: "done" }) + "\n"));
      } catch (e: any) {
        controller.enqueue(encoder.encode(JSON.stringify({ type: "error", error: e?.message }) + "\n"));
      } finally {
        controller.close();
      }
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "application/x-ndjson; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      "X-Accel-Buffering": "no",
    },
  });
}
