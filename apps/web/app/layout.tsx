import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "APKShield",
  description: "Fraud-ops platform for automated APK risk analysis",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>
        <header className="app-header">
          <a href="/" className="app-title">
            APKShield
          </a>
        </header>
        <main className="app-main">{children}</main>
      </body>
    </html>
  );
}
