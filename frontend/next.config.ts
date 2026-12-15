import type { NextConfig } from "next";
const nextConfig: NextConfig = {
  transpilePackages: [
    "@tiptap/react",
    "@tiptap/pm",
    "@tiptap/core",
    "@tiptap/starter-kit",
    "@tiptap/extension-underline",
    "@tiptap/extension-color",
    "@tiptap/extension-text-style",
    "@tiptap/extension-image",
    "@tiptap/extension-link",
  ],
  poweredByHeader: false,
  experimental: { useTypeScriptCli: false, workerThreads: true, cpus: 2 },
  async headers() {
    return [{
      source: "/:path*",
      headers: [
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "X-Frame-Options", value: "DENY" },
        { key: "Referrer-Policy", value: "no-referrer" },
      ],
    }];
  },
  async rewrites() {
    return [
      {
        source: "/api/:path*",
        destination: `${process.env.BACKEND_INTERNAL_URL ?? "http://127.0.0.1:8001"}/api/:path*`,
      },
    ];
  },
};
export default nextConfig;
