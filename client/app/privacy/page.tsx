import Link from "next/link";
import { SiteHeader } from "../../components/SiteHeader";
import { SiteFooter } from "../../components/SiteFooter";

export default function PrivacyPage() {
  return (
    <div className="min-h-screen bg-ink text-paper">
      <SiteHeader active="home" />
      <div className="mx-auto max-w-2xl px-5 py-16 sm:px-8 lg:py-24">
        <h1 className="text-3xl font-extrabold tracking-tight text-paper mb-8">Privacy Policy</h1>
        <p className="text-inkmuted leading-7 mb-6">
          Effective date: December 2026. CyberShield (&quot;we&quot;, &quot;us&quot;, &quot;our&quot;) operates the
          CyberShield website and browser extension (the &quot;Service&quot;). This page informs you
          about our policies regarding the collection, use, and disclosure of personal data.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">1. Information We Collect</h2>
        <p className="text-inkmuted leading-7 mb-4">
          When you use the Service to scan a message, URL, or page, the text you submit is
          sent to our analysis backend for scam detection. If you consent to save the scan,
          the input is stored (redacted when consent is not given) alongside the risk score
          and detection reasons. We do not sell your data to third parties.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">2. How We Use Your Data</h2>
        <p className="text-inkmuted leading-7 mb-4">
          Submitted content is used solely to (a) return a scam-risk verdict, (b) improve
          detection accuracy for your language and region, and (c) generate aggregate threat
          intelligence (anonymised, no personally identifiable information). We do not use
          your inputs for advertising.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">3. Data Storage</h2>
        <p className="text-inkmuted leading-7 mb-4">
          Scan records are stored in a PostgreSQL database with access controls. History is
          retained for 24 hours in your browser localStorage unless you consent to server-side
          persistence. You may delete your history at any time.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">4. Third-Party Services</h2>
        <p className="text-inkmuted leading-7 mb-4">
          We may query public threat-intelligence feeds (URLhaus, OpenPhish, VirusTotal) and,
          when configured, external AI models for explanation. These services receive only the
          URLs or text fragments you submit — not your identity.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">5. Your Rights</h2>
        <p className="text-inkmuted leading-7 mb-4">
          You may request access to, correction of, or deletion of your stored scan data by
          contacting us. Local browser history can be cleared from the Settings page.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">6. Contact</h2>
        <p className="text-inkmuted leading-7 mb-4">
          Questions about this policy: privacy@cybershield.example
        </p>

        <div className="mt-12 pt-8 border-t border-darkline">
          <Link href="/" className="text-accent hover:underline">
            &larr; Back to scanner
          </Link>
        </div>
      </div>
      <SiteFooter />
    </div>
  );
}
