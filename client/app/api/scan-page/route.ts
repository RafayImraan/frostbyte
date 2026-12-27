import { NextResponse } from "next/server";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";
const SERVER_API_KEY = process.env.CYBERSHIELD_SERVER_API_KEY || "";

export const runtime = "nodejs";

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const headers: HeadersInit = { "Content-Type": "application/json" };
    if (SERVER_API_KEY) {
      headers["Authorization"] = `Bearer ${SERVER_API_KEY}`;
    }
    const res = await fetch(`${API_BASE}/scan-page`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });
    const data = await res.json();
    return NextResponse.json(data, { status: res.status });
  } catch {
    return NextResponse.json({ detail: "Proxy error" }, { status: 502 });
  }
}
