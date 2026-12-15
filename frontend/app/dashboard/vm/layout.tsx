import type { Metadata } from "next";
import type { ReactNode } from "react";
import VmLayoutClient from "./VmLayoutClient";

export const metadata: Metadata = { title: { absolute: "Vulnerability Manager" } };

export default function VmLayout({ children }: { children: ReactNode }) {
  return <VmLayoutClient>{children}</VmLayoutClient>;
}
