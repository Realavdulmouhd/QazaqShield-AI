import { Shell, localeParams, shellMetadata, shellViewport } from "@/components/Shell";

// Nonce-based CSP requires per-request rendering (static HTML cannot carry a fresh nonce).
export const dynamic = "force-dynamic";
export const generateStaticParams = localeParams;
export const generateMetadata = shellMetadata;
export const viewport = shellViewport;

export default function Layout({ children, params }: { children: React.ReactNode; params: Promise<{ locale: string }> }) {
  return (
    <Shell area="account" params={params}>
      {children}
    </Shell>
  );
}
