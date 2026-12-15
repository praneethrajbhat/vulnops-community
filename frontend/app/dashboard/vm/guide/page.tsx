"use client";
// How to use: the same guide as on the home page (reference screenshot 02).
import HowToUse from "@/components/vm/HowToUse";

export default function GuidePage() {
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>How to use the Vulnerability Manager</h1>
      <HowToUse />
    </>
  );
}
