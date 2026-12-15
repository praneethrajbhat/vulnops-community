import type { Metadata } from "next";
import { Providers } from "@/components/Providers";
import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "VulnOps Community Edition",
    template: "%s | VulnOps Community Edition",
  },
  description: "Self-hosted vulnerability management, inventory, and remediation tracking.",
  authors: [{ name: "Praneethraj", url: "https://raj-bhat.com" }],
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" data-theme="dark" suppressHydrationWarning>
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
