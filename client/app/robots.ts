import type { MetadataRoute } from "next";

export default function robots(): MetadataRoute.Robots {
  return {
    rules: [
      {
        userAgent: "*",
        allow: "/",
        disallow: "/results",
      },
    ],
    sitemap: "https://frostbyte-xfvz.vercel.app/sitemap.xml",
  };
}
