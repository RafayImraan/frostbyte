import { NextResponse } from "next/server";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";
const SERVER_API_KEY = process.env.CYBERSHIELD_SERVER_API_KEY || "";

export const runtime = "nodejs";

export async function GET(req: Request) {
  try {
    const { searchParams } = new URL(req.url);
    const format = searchParams.get("format") || "json";
    const headers: HeadersInit = {};
    if (SERVER_API_KEY) {
      headers["Authorization"] = `Bearer ${SERVER_API_KEY}`;
    }
    const res = await fetch(`${API_BASE}/export?format=${format}`, {
      headers,
    });
    if (format === "csv") {
      return new NextResponse(res.body, {
        status: res.status,
        headers: {
          "Content-Type": "text/csv",
          "Content-Disposition": res.headers.get("content-disposition") || "attachment; filename=cybershield-scans.csv",
        },
      });
    }
    const data = await res.json();
    return NextResponse.json(data, { status: res.status });
  } catch {
    return NextResponse.json({ detail: "Proxy error" }, { status: 502 });
  }
}
