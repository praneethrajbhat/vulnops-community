import Link from "next/link";
import { ShieldCheck } from "lucide-react";

export default function Home() {
  return (
    <main style={{ maxWidth: 720, margin: "12vh auto", padding: "0 1.5rem" }}>
      <ShieldCheck size={42} color="var(--brand-teal)" aria-hidden="true" />
      <h1>VulnOps Community Edition</h1>
      <p>Import vulnerability scans, track affected assets, and coordinate remediation across your estates.</p>
      <Link href="/login" className="btn btn-primary">Sign in</Link>
    </main>
  );
}
