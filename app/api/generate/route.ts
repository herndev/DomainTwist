import { NextRequest, NextResponse } from "next/server";
import { fuzz, FuzzerId } from "@/lib/fuzz";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const domain = String(body.domain || "").trim();
    if (!domain) return NextResponse.json({ error: "domain required" }, { status: 400 });

    const fuzzers = Array.isArray(body.fuzzers) ? (body.fuzzers as FuzzerId[]) : undefined;
    const extraTlds = Array.isArray(body.extraTlds)
      ? body.extraTlds.map((t: string) => String(t).replace(/^\./, "").toLowerCase()).filter(Boolean)
      : undefined;
    const comboWords = Array.isArray(body.comboWords)
      ? body.comboWords.map((w: string) => String(w).toLowerCase()).filter(Boolean)
      : undefined;
    const maxResults = Number(body.maxResults) > 0 ? Number(body.maxResults) : 5000;

    const results = fuzz(domain, { fuzzers, extraTlds, comboWords, maxResults });
    return NextResponse.json({ count: results.length, results });
  } catch (e: any) {
    return NextResponse.json({ error: e?.message || "bad request" }, { status: 400 });
  }
}
