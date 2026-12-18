import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "DomainTwist — typo & look-alike domain finder",
  description:
    "Generate typo, homoglyph and look-alike domain permutations for brand protection and phishing detection, and check availability fast.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
